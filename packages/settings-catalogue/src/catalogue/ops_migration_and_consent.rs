//! Handler for `PrepareStoreRootMigrationPlan` in [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::StoreRootRelocationMode;
use storage_port::call::StorageCallParams;
use storage_port::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointResponseParams,
    STORAGE_BYTES64_WIDTH, StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointOperationKind, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointRequestView, StorageCheckpointResultForm,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageStageOperationPlan,
    StorageTableId, StorageTableSchemaForm,
};
use storage_port::port::{StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload};

use crate::admission::{SettingValue, UpdateStoreRootPathParams};
use crate::declaration::{ConsentTraceOperationKind, SettingScopeIdentifier};
use crate::error::{
    CoincidingStoreRootsPair, LocalRefusalSettingsErrorParams, SettingsCatalogueError,
    SettingsClassifiedErrorCause, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsMigrationRefusalKind, SettingsSingleUseRecoveryInput, StorageSettingsErrorParams,
};

use super::interface::{
    ConsentTraceEventId, ConsentTraceRecord, PrepareStoreRootMigrationPlanRequest,
    SettingsCatalogueDeps, SettingsStorageRecordVersion, StoreRootMigrationPlanDescriptor,
    ValidatedConsentTraceEventIdParams,
};
use super::ops_read_and_init::CallerAuthContext;
use super::storage_backup_and_trace::{
    PreApplyBackupParams, append_consent_trace_records, persist_pre_apply_backup,
};
use super::storage_ops::{StorageExecContext, load_active_settings};

pub(super) async fn handle_prepare_store_root_migration_plan(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    req: PrepareStoreRootMigrationPlanRequest,
) -> Result<StoreRootMigrationPlanDescriptor, SettingsCatalogueError> {
    let (Some(store_root_kind), Some(storage_root)) = (
        req.setting.store_root_kind(),
        CoincidingStoreRootsPair::storage_root_for_setting(req.setting),
    ) else {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::SettingNotStoreRoot,
                setting: Some(req.setting),
                store_root: None,
            },
            auth.presence_proof.take(),
        ));
    };

    let source_path = auth
        .policy_context
        .current_store_roots()
        .get(store_root_kind)
        .clone();
    if req.target_path.normalized_key() == source_path.normalized_key() {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::TargetMatchesCurrentPath,
                setting: Some(req.setting),
                store_root: Some(storage_root),
            },
            auth.presence_proof.take(),
        ));
    }

    let fencing_contradiction = ctx
        .fencing_token
        .is_some_and(|outer| outer != req.fencing_token);
    if req.checkpoint_id_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH]
        || fencing_contradiction
        || req.target_schema_version.wire_code() < ctx.schema_version.wire_code()
    {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(req.setting),
            },
            auth.presence_proof.take(),
        ));
    }

    let effective_store_roots = match auth.policy_context.current_store_roots().with_updated_root(
        UpdateStoreRootPathParams {
            root: store_root_kind,
            new_path: req.target_path.clone(),
        },
    ) {
        Ok(updated) => updated,
        Err(err) => {
            let parts = err.into_parts();
            let proof = auth.presence_proof.take();
            let context = Some(ctx.failure_context(Some(req.setting), None));
            return match parts.cause.classify_cause() {
                SettingsClassifiedErrorCause::Local(local) => Err(
                    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                        cause: local,
                        context,
                        unconsumed_single_use_input: proof,
                    }),
                ),
                SettingsClassifiedErrorCause::Storage { source, .. } => Err(
                    SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                        source: *source,
                        context,
                    }),
                ),
            };
        }
    };

    if !auth
        .authority_tier
        .satisfies_required_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
        || auth.confirmation_surface.is_none()
    {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: ctx.surface,
                setting: Some(req.setting),
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            auth.presence_proof.take(),
        ));
    }

    let expected_prepare_form = StorageCheckpointForm::PrepareMigration {
        store_root: storage_root,
        source_version: ctx.schema_version,
        target_version: req.target_schema_version,
    };

    let Some(proof) = auth.presence_proof.take() else {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MissingMigrationTicket,
                setting: Some(req.setting),
                store_root: Some(storage_root),
            },
            None,
        ));
    };

    let ticket = match proof {
        SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(t) => t,
        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(nonce) => {
            return Err(ctx.local_error(
                Some(req.setting),
                None,
                SettingsLocalRefusalCause::MigrationPlanRefused {
                    kind: SettingsMigrationRefusalKind::MigrationTicketFormMismatch,
                    setting: Some(req.setting),
                    store_root: Some(storage_root),
                },
                Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    nonce,
                )),
            ));
        }
    };

    if ticket.checkpoint_form() != expected_prepare_form
        || ticket
            .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                accepted_form: expected_prepare_form,
            })
            .is_err()
    {
        return Err(ctx.local_error(
            Some(req.setting),
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MigrationTicketFormMismatch,
                setting: Some(req.setting),
                store_root: Some(storage_root),
            },
            Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                ticket,
            )),
        ));
    }

    let mut unconsumed = Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
        ticket,
    ));

    let existing =
        load_active_settings(deps, ctx, "migration:scan_existing", &mut unconsumed).await?;
    let pre_migration_backup_id = persist_pre_apply_backup(
        deps,
        ctx,
        PreApplyBackupParams {
            existing_rows: &existing,
            policy_context: &auth.policy_context,
            max_backup_bytes: req.max_backup_bytes,
            label_prefix: "migration:pre_backup",
        },
        &mut unconsumed,
    )
    .await?;

    let mut table_schemas: BTreeSet<StorageTableSchemaForm> = BTreeSet::new();
    if let Some(member) = deps.storage_call_deps.member(ctx.storage_identifier) {
        for &schema in member.declaration.accepted_table_schemas() {
            if schema.store_root() == storage_root && schema.schema_version() == ctx.schema_version
            {
                table_schemas.insert(schema);
            }
        }
    }
    if table_schemas.is_empty() {
        table_schemas.insert(StorageTableSchemaForm::Settings {
            schema_version: ctx.schema_version,
            principal_id_form: ctx.principal_id_form,
        });
        table_schemas.insert(StorageTableSchemaForm::ConsentTrace {
            schema_version: ctx.schema_version,
            principal_id_form: ctx.principal_id_form,
        });
    }

    let child_key = match ctx.derive_child_key(b"migration:prepare_checkpoint") {
        Ok(k) => k,
        Err(cause) => {
            return Err(ctx.local_error(
                Some(req.setting),
                Some(StorageTableId::Settings),
                cause,
                unconsumed.take(),
            ));
        }
    };
    let mut fp_input = Vec::from(req.checkpoint_id_bytes64);
    fp_input.extend_from_slice(req.target_path.normalized_key().as_bytes());
    let fp = match StorageExecContext::fingerprint_bytes(&fp_input) {
        Ok(f) => f,
        Err(cause) => {
            return Err(ctx.local_error(
                Some(req.setting),
                Some(StorageTableId::Settings),
                cause,
                unconsumed.take(),
            ));
        }
    };

    let cp_request =
        match StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
            form: expected_prepare_form,
            view: StorageCheckpointRequestView {
                idempotency_key: child_key,
                fencing_token: Some(req.fencing_token),
                input_fingerprint: fp,
                checkpoint_id_bytes64: req.checkpoint_id_bytes64,
                requested_at_unix_millis: ctx.timestamp.unix_millis(),
                table_schemas,
            },
        }) {
            Ok(r) => r,
            Err(_) => {
                return Err(ctx.local_error(
                    Some(req.setting),
                    Some(StorageTableId::Settings),
                    SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::SerializationFailed,
                        setting: Some(req.setting),
                    },
                    unconsumed.take(),
                ));
            }
        };
    let plan_params = match StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: storage_root,
            operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
            source_or_active_version: ctx.schema_version,
            target_version: req.target_schema_version,
        },
    }) {
        Ok(p) => p,
        Err(_) => {
            return Err(ctx.local_error(
                Some(req.setting),
                Some(StorageTableId::Settings),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::SerializationFailed,
                    setting: Some(req.setting),
                },
                unconsumed.take(),
            ));
        }
    };

    let ticket_for_storage = match unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(t)) => Some(t),
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(_)) | None => None,
    };

    let output = match (deps.call_storage)(
        &deps.storage_call_deps,
        StorageCallParams {
            identifier: ctx.storage_identifier,
            plan_params,
        },
        StoragePayload {
            idempotency_key: child_key,
            fencing_token: Some(req.fencing_token),
            input_fingerprint: Some(fp),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                StorageCheckpointInvocationInputs {
                    request: cp_request,
                    migration_ticket: ticket_for_storage,
                },
            )),
        },
    )
    .await
    {
        Ok(out) => out,
        Err(err) => {
            return Err(ctx.map_storage_error(
                Some(req.setting),
                StorageTableId::Settings,
                err,
                None,
            ));
        }
    };

    let StorageOutput::Checkpoint(cp_product) = output else {
        return Err(ctx.local_error(
            Some(req.setting),
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(req.setting),
            },
            None,
        ));
    };
    let expected_res_form = StorageCheckpointResultForm::from_request_form(expected_prepare_form);
    let decoded = match cp_product.decode_receipt(DecodeStorageCheckpointResponseParams {
        accepted_form: expected_res_form,
        expected_request_form: Some(expected_prepare_form),
    }) {
        Ok(d) => d,
        Err(_) => {
            return Err(ctx.local_error(
                Some(req.setting),
                Some(StorageTableId::Settings),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                    setting: Some(req.setting),
                },
                None,
            ));
        }
    };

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
        setting: Some(req.setting),
        scope: SettingScopeIdentifier::Machine,
        consent_item: None,
        old_value: Some(SettingValue::StoreRootPath(source_path.clone())),
        new_value: Some(SettingValue::StoreRootPath(req.target_path.clone())),
        operation: ConsentTraceOperationKind::RepointStoreRoot,
        flags: req.consent_flags,
        recorded_at_unix_millis: ctx.timestamp,
    };
    let recorded =
        append_consent_trace_records(deps, ctx, vec![trace], "migration:consent", None).await?;
    let consent_trace_event_id = recorded.first().map_or(placeholder_event, |r| r.event_id);

    let relocation_mode = store_root_kind.relocation_mode();
    let requires_daemon_restart = match relocation_mode {
        StoreRootRelocationMode::RepointableMigrationRequired => false,
        StoreRootRelocationMode::RepointableMigrationWithRestart => true,
    };

    Ok(StoreRootMigrationPlanDescriptor {
        setting: req.setting,
        store_root_kind,
        storage_root,
        relocation_mode,
        source_path,
        target_path: req.target_path,
        effective_store_roots,
        fencing_token: req.fencing_token,
        source_schema_version: ctx.schema_version,
        target_schema_version: req.target_schema_version,
        prepared_checkpoint_form: expected_prepare_form,
        commit_checkpoint_form: StorageCheckpointForm::CommitMigration {
            store_root: storage_root,
            source_version: ctx.schema_version,
            target_version: req.target_schema_version,
        },
        rollback_checkpoint_form: StorageCheckpointForm::RollbackCheckpoint {
            store_root: storage_root,
            target_version: ctx.schema_version,
        },
        checkpoint_receipt: decoded.view,
        pre_migration_backup_id,
        consent_trace_event_id,
        requires_daemon_restart,
    })
}
