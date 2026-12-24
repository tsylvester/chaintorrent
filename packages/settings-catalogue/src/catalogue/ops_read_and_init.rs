//! Handlers for `QuerySchema`, `ReadEffectiveSettings`, and `InitializeOrReinstall` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseWrapper};
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use platform_paths_port::declaration::StoreRootKind;
use storage_port::declaration::{
    PrincipalScopedMetadataRecordView, StorageTableId, StorageTableOperationView,
    StorageTableRecordView,
};

use crate::admission::{
    AdmittedSettingsMutationOutcome, ProposedSettingsSnapshot, SettingValue,
    SettingsAdmissionCaller, SettingsAdmissionParams, SettingsAdmissionPayload,
    SettingsAdmissionPolicyContext, ValidatedCallerAuthority, ValidatedPresenceConfirmationNonce,
    ValidatedPresenceConfirmationNonceConstructorParams, ValidatedSettingsAdmissionCallerParams,
};
use crate::declaration::{
    BandwidthLimitDescriptor, ConsentItemIdentifier, IdleCpuLimitDescriptor,
    SETTINGS_CATALOGUE_COUNT, SettingApplyModeIdentifier, SettingIdentifier,
    SettingScopeIdentifier, SettingsDocumentVersion, build_default_settings_catalogue_snapshot,
    catalogue_entries,
};
use crate::error::{
    SettingsCatalogueError, SettingsConstraintViolationKind, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::codec::encode_stored_setting_row;
use super::interface::{
    ConsentTraceEventId, ConsentTraceRecord, EffectiveSettingsView, InitializeOrReinstallReceipt,
    InitializeOrReinstallRequest, MAX_CONSENT_TRACE_BATCH_SIZE, QuerySchemaRequest,
    ReadEffectiveSettingsRequest, SettingsCatalogueDeps, SettingsDiagnosticSummary,
    SettingsSchemaItemView, SettingsSchemaView, SettingsStorageRecordVersion, StoredSettingRecord,
    ValidatedConsentTraceEventIdParams,
};
use super::storage_backup_and_trace::append_consent_trace_records;
use super::storage_ops::{StorageExecContext, load_active_settings};
use super::storage_write::commit_batched_ops;
use super::values::active_setting_key;

pub(super) struct CallerAuthContext {
    pub(super) authority_tier: IpcCallerAuthorityTier,
    pub(super) confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    pub(super) presence_proof: Option<SettingsSingleUseRecoveryInput>,
    pub(super) policy_context: SettingsAdmissionPolicyContext,
}

pub(super) fn validate_required_presence_nonce(
    ctx: &StorageExecContext,
    auth: &mut CallerAuthContext,
    setting: Option<SettingIdentifier>,
    scope: Option<SettingScopeIdentifier>,
) -> Result<
    (
        IpcPresenceConfirmationSurface,
        ValidatedPresenceConfirmationNonce,
    ),
    SettingsCatalogueError,
> {
    let local_presence_err = |proof: Option<SettingsSingleUseRecoveryInput>| {
        ctx.local_error(
            setting,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: ctx.surface,
                setting,
                scope,
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            proof,
        )
    };
    if !auth
        .authority_tier
        .satisfies_required_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
    {
        return Err(local_presence_err(auth.presence_proof.take()));
    }
    let Some(confirmation_surface) = auth.confirmation_surface else {
        return Err(local_presence_err(auth.presence_proof.take()));
    };
    let Some(proof) = auth.presence_proof.take() else {
        return Err(local_presence_err(None));
    };
    let wrapper = match proof {
        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w) => w,
        SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(ticket) => {
            return Err(local_presence_err(Some(
                SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(ticket),
            )));
        }
    };
    let validated = ValidatedPresenceConfirmationNonce::try_new(
        ValidatedPresenceConfirmationNonceConstructorParams {
            surface: ctx.surface,
            setting,
            scope,
            wrapper,
        },
    )?;
    Ok((confirmation_surface, validated))
}

pub(super) fn handle_query_schema(
    ctx: &StorageExecContext,
    req: QuerySchemaRequest,
) -> SettingsSchemaView {
    let mut items = Vec::new();
    for &entry in catalogue_entries() {
        if let Some(cat) = req.category_filter
            && entry.category != cat
        {
            continue;
        }
        if let Some(exp) = req.exposure_filter
            && entry.exposure != exp
        {
            continue;
        }
        items.push(SettingsSchemaItemView {
            entry,
            required_ipc_authority_tier: entry.required_ipc_authority_tier(),
            default_value: entry.identifier.default_value(),
            is_editable_in_mvp: entry.exposure.is_editable_in_mvp(),
            shown_at_install: entry.exposure.shown_at_install(),
            requires_daemon_restart: entry.apply_mode.requires_daemon_restart(),
            requires_migration_job: entry.apply_mode.requires_migration_job(),
            store_root_relocation_mode: entry.linked_store_root.map(StoreRootKind::relocation_mode),
        });
    }
    let consent_items: BTreeSet<ConsentItemIdentifier> =
        ConsentItemIdentifier::ALL.into_iter().collect();
    let store_root_settings: BTreeSet<SettingIdentifier> = StoreRootKind::ALL
        .into_iter()
        .map(SettingIdentifier::for_store_root_kind)
        .collect();
    SettingsSchemaView {
        document_version: SettingsDocumentVersion::V1,
        storage_schema_version: ctx.schema_version,
        total_declared_settings: SETTINGS_CATALOGUE_COUNT,
        consent_items,
        store_root_settings,
        items,
    }
}

pub(super) async fn handle_read_effective_settings(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    req: ReadEffectiveSettingsRequest,
) -> Result<EffectiveSettingsView, SettingsCatalogueError> {
    let mut no_proof = None;
    let all_entries =
        load_active_settings(deps, ctx, "read_effective:scan_settings", &mut no_proof).await?;

    let stored_record_count = all_entries.len();
    let user_override_count = all_entries.values().filter(|r| r.is_user_override).count();
    let cache_only_mode = if let Some(SettingValue::BooleanToggle(enabled)) = all_entries
        .get(&SettingIdentifier::CacheOnlyMode)
        .and_then(|r| r.effective_value.as_ref())
    {
        *enabled
    } else {
        false
    };
    let upload_bandwidth_limit = if let Some(SettingValue::BandwidthLimit(limit)) = all_entries
        .get(&SettingIdentifier::SeedingUploadBandwidthLimit)
        .and_then(|r| r.effective_value.as_ref())
    {
        *limit
    } else {
        BandwidthLimitDescriptor::Unlimited
    };
    let idle_cpu_limit = if let Some(SettingValue::IdleCpuLimit(limit)) = all_entries
        .get(&SettingIdentifier::SeedingIdleCpuLimit)
        .and_then(|r| r.effective_value.as_ref())
    {
        *limit
    } else {
        IdleCpuLimitDescriptor::Unlimited
    };
    let configured_store_root_count = StoreRootKind::ALL
        .into_iter()
        .filter(|root| all_entries.contains_key(&SettingIdentifier::for_store_root_kind(*root)))
        .count();
    let pending_restart_required = all_entries
        .values()
        .any(|r| r.is_user_override && r.apply_mode.requires_daemon_restart());

    let diagnostics = SettingsDiagnosticSummary {
        active_schema_version: ctx.schema_version,
        declared_setting_count: SETTINGS_CATALOGUE_COUNT,
        stored_record_count,
        user_override_count,
        cache_only_mode,
        upload_bandwidth_limit,
        idle_cpu_limit,
        configured_store_root_count,
        pending_restart_required,
    };

    let all_defaults = build_default_settings_catalogue_snapshot();
    let (entries, defaults) = match req.filter_settings {
        Some(filter) => {
            let filtered_entries = all_entries
                .into_iter()
                .filter(|(k, _)| filter.contains(k))
                .collect();
            let filtered_defaults = all_defaults
                .into_iter()
                .filter(|(k, _)| filter.contains(k))
                .collect();
            (filtered_entries, filtered_defaults)
        }
        None => (all_entries, all_defaults),
    };

    Ok(EffectiveSettingsView {
        entries,
        defaults,
        diagnostics,
    })
}

pub(super) async fn handle_initialize_or_reinstall(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    req: InitializeOrReinstallRequest,
) -> Result<InitializeOrReinstallReceipt, SettingsCatalogueError> {
    let (confirmation_surface, validated_nonce) = validate_required_presence_nonce(
        ctx,
        &mut auth,
        None,
        Some(SettingScopeIdentifier::Machine),
    )?;
    let mut unconsumed = Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
        validated_nonce.into_single_use_wrapper(),
    ));

    if req.initial_consents.len() > MAX_CONSENT_TRACE_BATCH_SIZE
        || req.target_schema_version.wire_code() < ctx.schema_version.wire_code()
    {
        return Err(ctx.local_error(
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            unconsumed.take(),
        ));
    }

    for (&setting, val) in &req.default_values {
        let entry = setting.catalogue_entry();
        match entry.apply_mode {
            SettingApplyModeIdentifier::ReservedUnavailable => {
                return Err(ctx.local_error(
                    Some(setting),
                    None,
                    SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                        setting,
                        consent_item: ConsentItemIdentifier::AccountLink,
                    },
                    unconsumed.take(),
                ));
            }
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
                    unconsumed.take(),
                ));
            }
            SettingApplyModeIdentifier::Live
            | SettingApplyModeIdentifier::NextJob
            | SettingApplyModeIdentifier::MigrationJob
            | SettingApplyModeIdentifier::MigrationJobWithRestart
            | SettingApplyModeIdentifier::Restart => {
                if val.value_domain() != entry.value_domain {
                    return Err(ctx.local_error(
                        Some(setting),
                        None,
                        SettingsLocalRefusalCause::ConstraintViolation {
                            setting,
                            violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                            expected_domain: Some(entry.value_domain),
                            bound_field: None,
                        },
                        unconsumed.take(),
                    ));
                }
            }
        }
    }

    let existing = load_active_settings(
        deps,
        ctx,
        "init_or_reinstall:scan_existing",
        &mut unconsumed,
    )
    .await?;

    let preserved_override_settings: BTreeSet<SettingIdentifier> = existing
        .iter()
        .filter(|(_, row)| row.is_user_override)
        .map(|(&setting, _)| setting)
        .collect();

    let mut candidate_entries: BTreeMap<SettingIdentifier, SettingValue> = BTreeMap::new();
    let mut default_only_keys: BTreeSet<SettingIdentifier> = BTreeSet::new();
    let mut onboarding_applied_keys: BTreeSet<SettingIdentifier> = BTreeSet::new();

    for (setting, value) in req.default_values {
        if !existing.contains_key(&setting) {
            candidate_entries.insert(setting, value);
            default_only_keys.insert(setting);
        }
    }
    for (setting, value) in req.onboarding_overrides.entries {
        if !preserved_override_settings.contains(&setting) {
            default_only_keys.remove(&setting);
            onboarding_applied_keys.insert(setting);
            candidate_entries.insert(setting, value);
        }
    }

    let mut effective_cache_only_mode = auth.policy_context.current_cache_only_mode();
    let mut requires_daemon_restart = false;
    let mut requires_migration_job = false;

    let admitted_entries: BTreeMap<SettingIdentifier, SettingValue> = if !candidate_entries
        .is_empty()
        || !req.onboarding_overrides.extra_targets.is_empty()
    {
        let Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(nonce_wrapper)) =
            unconsumed.take()
        else {
            return Err(ctx.local_error(
                None,
                None,
                SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface: ctx.surface,
                    setting: None,
                    scope: Some(SettingScopeIdentifier::Machine),
                    required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                },
                None,
            ));
        };
        let validated = ValidatedPresenceConfirmationNonce::try_new(
            ValidatedPresenceConfirmationNonceConstructorParams {
                surface: ctx.surface,
                setting: None,
                scope: Some(SettingScopeIdentifier::Machine),
                wrapper: nonce_wrapper,
            },
        )?;
        let Some(principal) = ctx.principal.clone() else {
            return Err(ctx.local_error(
                None,
                None,
                SettingsLocalRefusalCause::ControlPrincipalRequired {
                    surface: ctx.surface,
                    setting: None,
                },
                Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    validated.into_single_use_wrapper(),
                )),
            ));
        };
        let caller =
            SettingsAdmissionCaller::from_validated(ValidatedSettingsAdmissionCallerParams {
                surface: ctx.surface,
                authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
                    principal,
                    confirmation_surface,
                    presence_nonce: validated,
                },
            });
        let admitted = (deps.admit_settings_mutation)(
            &deps.admission_deps,
            SettingsAdmissionParams {
                policy_context: auth.policy_context.clone(),
                caller,
            },
            SettingsAdmissionPayload::FullSnapshot(ProposedSettingsSnapshot {
                entries: candidate_entries,
                extra_targets: req.onboarding_overrides.extra_targets,
            }),
        )?;
        let parts = admitted.into_parts();
        unconsumed = parts
            .presence_nonce
            .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);
        effective_cache_only_mode = parts.effective_cache_only_mode;
        requires_daemon_restart = parts.requires_daemon_restart;
        requires_migration_job = parts.requires_migration_job;
        match parts.outcome {
            AdmittedSettingsMutationOutcome::FullSnapshot(snapshot) => snapshot.entries().clone(),
            AdmittedSettingsMutationOutcome::SingleUpdate(_) => {
                return Err(ctx.local_error(
                    None,
                    None,
                    SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                        setting: None,
                    },
                    unconsumed.take(),
                ));
            }
        }
    } else {
        BTreeMap::new()
    };

    let mut target_ctx = ctx.clone();
    target_ctx.schema_version = req.target_schema_version;

    let mut settings_ops = Vec::with_capacity(admitted_entries.len());
    for (setting, value) in admitted_entries {
        let entry = setting.catalogue_entry();
        let is_user_override = onboarding_applied_keys.contains(&setting);
        let record = StoredSettingRecord {
            setting,
            scope: entry.scope,
            apply_mode: entry.apply_mode,
            schema_version: req.target_schema_version,
            record_version: SettingsStorageRecordVersion::V1,
            is_user_override,
            default_value: setting.default_value(),
            effective_value: Some(value),
            last_changed_surface: ctx.surface,
            last_changed_principal: ctx.principal.clone(),
            updated_at_unix_millis: ctx.timestamp,
        };
        let bytes = match encode_stored_setting_row(&record) {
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
        settings_ops.push(StorageTableOperationView::UpsertRecord {
            key: active_setting_key(req.target_schema_version, setting),
            record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: req.target_schema_version,
                    acting_principal: ctx.principal.clone(),
                    recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                    canonical_data_bytes: bytes,
                },
            )),
        });
    }

    let nonce_for_settings: Option<SingleUseWrapper> = if !settings_ops.is_empty() {
        match unconsumed.take() {
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
            Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
        }
    } else {
        None
    };
    if !settings_ops.is_empty() {
        commit_batched_ops(
            deps,
            &target_ctx,
            StorageTableId::Settings,
            settings_ops,
            "init_or_reinstall:write_settings",
            nonce_for_settings,
        )
        .await?;
    }

    let placeholder_event =
        ConsentTraceEventId::from_validated(ValidatedConsentTraceEventIdParams {
            recorded_at_unix_millis: ctx.timestamp,
            sequence: NonZeroU64::MIN,
        });
    let consent_records: Vec<ConsentTraceRecord> = req
        .initial_consents
        .into_iter()
        .map(|input| ConsentTraceRecord {
            event_id: placeholder_event,
            schema_version: req.target_schema_version,
            record_version: SettingsStorageRecordVersion::V1,
            surface: ctx.surface,
            principal: ctx.principal.clone(),
            setting: input.setting(),
            scope: input.scope(),
            consent_item: Some(input.consent_item()),
            old_value: input.old_value().cloned(),
            new_value: input.new_value().cloned(),
            operation: input.operation(),
            flags: input.flags(),
            recorded_at_unix_millis: ctx.timestamp,
        })
        .collect();
    let recorded_consent_trace_count = consent_records.len();
    let nonce_for_consent: Option<SingleUseWrapper> = match unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    if !consent_records.is_empty() {
        let _ = append_consent_trace_records(
            deps,
            &target_ctx,
            consent_records,
            "init_or_reinstall:consent",
            nonce_for_consent,
        )
        .await?;
    }

    Ok(InitializeOrReinstallReceipt {
        active_schema_version: req.target_schema_version,
        preserved_override_settings,
        initialized_default_count: default_only_keys.len(),
        applied_onboarding_override_count: onboarding_applied_keys.len(),
        recorded_consent_trace_count,
        effective_cache_only_mode,
        requires_daemon_restart,
        requires_migration_job,
    })
}
