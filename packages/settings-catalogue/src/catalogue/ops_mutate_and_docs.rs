//! Handlers for `UpdateSetting` and `ResetSetting` in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::{
    PrincipalScopedMetadataRecordView, StorageTableId, StorageTableOperationView,
    StorageTableRecordView,
};

use crate::admission::{
    AdmittedSettingsMutationOutcome, ProposedSettingTarget, ProposedSettingUpdate,
    RawSettingsAdmissionCallerParams, SettingsAdmissionCaller, SettingsAdmissionParams,
    SettingsAdmissionPayload,
};
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingApplyModeIdentifier, SettingIdentifier,
};
use crate::document_codec::SettingsDocumentByteCeiling;
use crate::error::{
    SettingsCatalogueError, SettingsConstraintViolationKind, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::codec::encode_stored_setting_row;
use super::interface::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceRecord, ResetSettingRequest,
    SettingMutationReceipt, SettingsCatalogueDeps, SettingsStorageRecordVersion,
    StoredSettingRecord, UpdateSettingRequest, ValidatedConsentTraceEventIdParams,
};
use super::ops_read_and_init::CallerAuthContext;
use super::storage_backup_and_trace::{
    PreApplyBackupParams, append_consent_trace_records, persist_pre_apply_backup,
};
use super::storage_ops::{StorageExecContext, load_active_settings};
use super::storage_write::commit_batched_ops;
use super::values::active_setting_key;

struct SingleSettingChangeParams {
    proposed_update: ProposedSettingUpdate,
    max_backup_bytes: SettingsDocumentByteCeiling,
    consent_flags: ConsentDisclosureFlags,
    is_user_override: bool,
    consent_operation: ConsentTraceOperationKind,
}

fn extract_target_setting(target: &ProposedSettingTarget) -> Option<SettingIdentifier> {
    match target {
        ProposedSettingTarget::Declared(id) => Some(*id),
        ProposedSettingTarget::ProtocolFixed(_)
        | ProposedSettingTarget::Forbidden(_)
        | ProposedSettingTarget::SecretAttempt { .. }
        | ProposedSettingTarget::RawKey(_) => None,
    }
}

async fn apply_single_setting_change(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    change: SingleSettingChangeParams,
) -> Result<SettingMutationReceipt, SettingsCatalogueError> {
    let target_setting = extract_target_setting(&change.proposed_update.target);

    match auth.presence_proof.take() {
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(ticket)) => {
            let target_requires_presence = target_setting.is_some_and(|s| {
                s.catalogue_entry().required_ipc_authority_tier()
                    == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
            });
            let cause = if target_requires_presence {
                SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface: ctx.surface,
                    setting: target_setting,
                    scope: target_setting.map(|s| s.catalogue_entry().scope),
                    required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                }
            } else {
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: target_setting,
                }
            };
            return Err(ctx.local_error(
                target_setting,
                None,
                cause,
                Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                    ticket,
                )),
            ));
        }
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(nonce)) => {
            auth.presence_proof = Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                nonce,
            ));
        }
        None => {}
    }

    if !change.is_user_override
        && let Some(setting) = target_setting
    {
        let entry = setting.catalogue_entry();
        match entry.apply_mode {
            SettingApplyModeIdentifier::InformationalOnly => {
                return Err(ctx.local_error(
                    Some(setting),
                    None,
                    SettingsLocalRefusalCause::ConstraintViolation {
                        setting,
                        violation: SettingsConstraintViolationKind::ImmutableInformationalSetting,
                        expected_domain: Some(entry.value_domain),
                        bound_field: None,
                    },
                    auth.presence_proof.take(),
                ));
            }
            SettingApplyModeIdentifier::ReservedUnavailable => {
                return Err(ctx.local_error(
                    Some(setting),
                    None,
                    SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                        setting,
                        consent_item: ConsentItemIdentifier::AccountLink,
                    },
                    auth.presence_proof.take(),
                ));
            }
            SettingApplyModeIdentifier::Live
            | SettingApplyModeIdentifier::NextJob
            | SettingApplyModeIdentifier::MigrationJob
            | SettingApplyModeIdentifier::MigrationJobWithRestart
            | SettingApplyModeIdentifier::Restart => {}
        }
    }

    let presence_nonce = match auth.presence_proof.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    let caller = SettingsAdmissionCaller::from_raw(RawSettingsAdmissionCallerParams {
        surface: ctx.surface,
        authority_tier: auth.authority_tier,
        principal: ctx.principal.clone(),
        confirmation_surface: auth.confirmation_surface,
        presence_nonce,
    });
    let admitted = (deps.admit_settings_mutation)(
        &deps.admission_deps,
        SettingsAdmissionParams {
            policy_context: auth.policy_context.clone(),
            caller,
        },
        SettingsAdmissionPayload::SingleUpdate(change.proposed_update),
    )?;
    let parts = admitted.into_parts();
    let mut unconsumed = parts
        .presence_nonce
        .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);
    let update = match parts.outcome {
        AdmittedSettingsMutationOutcome::SingleUpdate(u) => u,
        AdmittedSettingsMutationOutcome::FullSnapshot(_) => {
            return Err(ctx.local_error(
                target_setting,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: target_setting,
                },
                unconsumed.take(),
            ));
        }
    };

    let setting = update.setting();
    let entry = update.entry();
    let new_value = update.value().clone();

    let stored_record = StoredSettingRecord {
        setting,
        scope: entry.scope,
        apply_mode: entry.apply_mode,
        schema_version: ctx.schema_version,
        record_version: SettingsStorageRecordVersion::V1,
        is_user_override: change.is_user_override,
        default_value: setting.default_value(),
        effective_value: Some(new_value.clone()),
        last_changed_surface: ctx.surface,
        last_changed_principal: ctx.principal.clone(),
        updated_at_unix_millis: ctx.timestamp,
    };
    let encoded_row = match encode_stored_setting_row(&stored_record) {
        Ok(b) => b,
        Err(cause) => {
            return Err(ctx.local_error(
                Some(setting),
                Some(StorageTableId::Settings),
                cause,
                unconsumed.take(),
            ));
        }
    };

    let existing = load_active_settings(deps, ctx, "mutate:scan_existing", &mut unconsumed).await?;
    let old_value = existing
        .get(&setting)
        .and_then(|r| r.effective_value.clone());

    let pre_apply_backup_id = persist_pre_apply_backup(
        deps,
        ctx,
        PreApplyBackupParams {
            existing_rows: &existing,
            policy_context: &auth.policy_context,
            max_backup_bytes: change.max_backup_bytes,
            label_prefix: "mutate:pre_backup",
        },
        &mut unconsumed,
    )
    .await?;

    let custody_nonce = match unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    let write_op = StorageTableOperationView::UpsertRecord {
        key: active_setting_key(ctx.schema_version, setting),
        record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
            PrincipalScopedMetadataRecordView {
                record_schema_version: ctx.schema_version,
                acting_principal: ctx.principal.clone(),
                recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                canonical_data_bytes: encoded_row,
            },
        )),
    };
    commit_batched_ops(
        deps,
        ctx,
        StorageTableId::Settings,
        vec![write_op],
        "mutate:write_setting",
        custody_nonce,
    )
    .await?;

    let placeholder_event =
        ConsentTraceEventId::from_validated(ValidatedConsentTraceEventIdParams {
            recorded_at_unix_millis: ctx.timestamp,
            sequence: NonZeroU64::MIN,
        });
    let trace = ConsentTraceRecord {
        event_id: placeholder_event,
        schema_version: ctx.schema_version,
        record_version: SettingsStorageRecordVersion::V1,
        surface: ctx.surface,
        principal: ctx.principal.clone(),
        setting: Some(setting),
        scope: entry.scope,
        consent_item: entry.linked_consent_item,
        old_value: old_value.clone(),
        new_value: Some(new_value.clone()),
        operation: change.consent_operation,
        flags: change.consent_flags,
        recorded_at_unix_millis: ctx.timestamp,
    };
    let recorded =
        append_consent_trace_records(deps, ctx, vec![trace], "mutate:consent", None).await?;
    let consent_trace_event_id = recorded.first().map_or(placeholder_event, |r| r.event_id);

    Ok(SettingMutationReceipt {
        setting,
        scope: entry.scope,
        apply_mode: entry.apply_mode,
        pre_apply_backup_id,
        consent_trace_event_id,
        old_value,
        new_value,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
    })
}

pub(super) async fn handle_update_setting(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    auth: CallerAuthContext,
    req: UpdateSettingRequest,
) -> Result<SettingMutationReceipt, SettingsCatalogueError> {
    apply_single_setting_change(
        deps,
        ctx,
        auth,
        SingleSettingChangeParams {
            proposed_update: req.proposed_update,
            max_backup_bytes: req.max_backup_bytes,
            consent_flags: req.consent_flags,
            is_user_override: true,
            consent_operation: ConsentTraceOperationKind::UpdateSetting,
        },
    )
    .await
}

pub(super) async fn handle_reset_setting(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    auth: CallerAuthContext,
    req: ResetSettingRequest,
) -> Result<SettingMutationReceipt, SettingsCatalogueError> {
    apply_single_setting_change(
        deps,
        ctx,
        auth,
        SingleSettingChangeParams {
            proposed_update: ProposedSettingUpdate {
                target: ProposedSettingTarget::Declared(req.setting),
                value: req.reset_value,
            },
            max_backup_bytes: req.max_backup_bytes,
            consent_flags: req.consent_flags,
            is_user_override: false,
            consent_operation: ConsentTraceOperationKind::ResetSetting,
        },
    )
    .await
}
