//! Handlers for `ExportSettings`, `ImportSettings`, and `RestoreBackup` in [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use storage_port::declaration::{
    PrincipalScopedMetadataRecordView, StorageTableId, StorageTableOperationView,
    StorageTableRecordView,
};

use crate::admission::{
    AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParams, SettingValue,
    SettingsAdmissionCaller, SettingsAdmissionParams, SettingsAdmissionPolicyContext,
    ValidatedCallerAuthority, ValidatedPresenceConfirmationNonce,
    ValidatedPresenceConfirmationNonceConstructorParams, ValidatedSettingsAdmissionCallerParams,
};
use crate::declaration::{
    ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier, SettingsDocumentVersion,
};
use crate::document_codec::{
    EncodedSettingsDocument, EncodedSettingsDocumentConstructorParams, ImportSettingsDocumentDeps,
    ImportSettingsDocumentParams, ImportSettingsDocumentPayload, SettingsDocumentKind,
};
use crate::error::{
    SettingsBackupRefusalKind, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::codec::encode_stored_setting_row;
use super::codec_backup::{decode_backup_chunk_row, decode_backup_manifest_row};
use super::interface::{
    ConsentTraceEventId, ConsentTraceRecord, ExportSettingsRequest, ImportSettingsRequest,
    MAX_BACKUP_CHUNKS_PER_DOCUMENT, RestoreBackupRequest, SettingsCatalogueDeps,
    SettingsSnapshotApplyReceipt, SettingsStorageRecordVersion, StoredSettingRecord,
    ValidatedConsentTraceEventIdParams,
};
use super::ops_read_and_init::{CallerAuthContext, validate_required_presence_nonce};
use super::storage_backup_and_trace::{
    PreApplyBackupParams, append_consent_trace_records, persist_pre_apply_backup,
};
use super::storage_ops::{
    RangeScanParams, StorageExecContext, load_active_settings, range_scan_rows, read_single_row,
};
use super::storage_write::commit_batched_ops;
use super::values::{active_setting_key, backup_chunk_range_bounds};

pub(super) async fn handle_export_settings(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    policy_context: &SettingsAdmissionPolicyContext,
    req: ExportSettingsRequest,
) -> Result<EncodedSettingsDocument, SettingsCatalogueError> {
    let mut no_proof = None;
    let existing = load_active_settings(deps, ctx, "export:scan_settings", &mut no_proof).await?;
    let mut entries: BTreeMap<SettingIdentifier, SettingValue> = BTreeMap::new();
    for (setting, row) in existing {
        if let Some(val) = row.effective_value {
            entries.insert(setting, val);
        }
    }
    if entries.is_empty() {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            None,
        ));
    }
    let snapshot = AdmittedSettingsSnapshot::try_new(AdmittedSettingsSnapshotConstructorParams {
        entries,
        policy_context: policy_context.clone(),
        surface: ctx.surface,
    })?;
    EncodedSettingsDocument::try_new(EncodedSettingsDocumentConstructorParams {
        schema_version: SettingsDocumentVersion::V1,
        document_kind: SettingsDocumentKind::Export,
        exported_at_unix_millis: ctx.timestamp,
        max_document_bytes: req.max_document_bytes,
        surface: ctx.surface,
        snapshot,
    })
}

pub(super) async fn handle_import_settings(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    req: ImportSettingsRequest,
) -> Result<SettingsSnapshotApplyReceipt, SettingsCatalogueError> {
    let (confirmation_surface, validated_nonce) = validate_required_presence_nonce(
        ctx,
        &mut auth,
        None,
        Some(SettingScopeIdentifier::Machine),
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
                validated_nonce.into_single_use_wrapper(),
            )),
        ));
    };
    let caller = SettingsAdmissionCaller::from_validated(ValidatedSettingsAdmissionCallerParams {
        surface: ctx.surface,
        authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
            principal,
            confirmation_surface,
            presence_nonce: validated_nonce,
        },
    });
    let import_deps = ImportSettingsDocumentDeps {
        admission_deps: deps.admission_deps,
        admit_settings_mutation: deps.admit_settings_mutation,
    };
    let admitted_doc = (deps.import_document)(
        &import_deps,
        ImportSettingsDocumentParams {
            max_document_bytes: req.max_document_bytes,
            expected_kind: req.expected_kind,
            admission_params: SettingsAdmissionParams {
                policy_context: auth.policy_context.clone(),
                caller,
            },
        },
        req.document_payload,
    )?;
    let parts = admitted_doc.into_parts();
    let mut unconsumed = parts
        .presence_nonce
        .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);

    let mut ops = Vec::with_capacity(parts.snapshot.entries().len());
    for (&setting, value) in parts.snapshot.entries() {
        let entry = setting.catalogue_entry();
        let rec = StoredSettingRecord {
            setting,
            scope: entry.scope,
            apply_mode: entry.apply_mode,
            schema_version: ctx.schema_version,
            record_version: SettingsStorageRecordVersion::V1,
            is_user_override: true,
            default_value: setting.default_value(),
            effective_value: Some(value.clone()),
            last_changed_surface: ctx.surface,
            last_changed_principal: ctx.principal.clone(),
            updated_at_unix_millis: ctx.timestamp,
        };
        let bytes = match encode_stored_setting_row(&rec) {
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
        ops.push(StorageTableOperationView::UpsertRecord {
            key: active_setting_key(ctx.schema_version, setting),
            record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: ctx.schema_version,
                    acting_principal: ctx.principal.clone(),
                    recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                    canonical_data_bytes: bytes,
                },
            )),
        });
    }

    let existing = load_active_settings(deps, ctx, "import:scan_existing", &mut unconsumed).await?;
    let pre_apply_backup_id = persist_pre_apply_backup(
        deps,
        ctx,
        PreApplyBackupParams {
            existing_rows: &existing,
            policy_context: &auth.policy_context,
            max_backup_bytes: req.max_document_bytes,
            label_prefix: "import:pre_backup",
        },
        &mut unconsumed,
    )
    .await?;

    let applied_entry_count = ops.len();
    let custody_nonce = match unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    commit_batched_ops(
        deps,
        ctx,
        StorageTableId::Settings,
        ops,
        "import:write_settings",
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
        setting: None,
        scope: SettingScopeIdentifier::Machine,
        consent_item: None,
        old_value: None,
        new_value: None,
        operation: ConsentTraceOperationKind::ImportSettings,
        flags: req.consent_flags,
        recorded_at_unix_millis: ctx.timestamp,
    };
    let recorded =
        append_consent_trace_records(deps, ctx, vec![trace], "import:consent", None).await?;
    let consent_trace_event_id = recorded.first().map_or(placeholder_event, |r| r.event_id);

    Ok(SettingsSnapshotApplyReceipt {
        document_metadata: parts.metadata,
        applied_entry_count,
        removed_override_count: 0,
        pre_apply_backup_id,
        restored_from_backup_id: None,
        consent_trace_event_id,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
    })
}

pub(super) async fn handle_restore_backup(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut auth: CallerAuthContext,
    req: RestoreBackupRequest,
) -> Result<SettingsSnapshotApplyReceipt, SettingsCatalogueError> {
    let (confirmation_surface, validated_nonce) = validate_required_presence_nonce(
        ctx,
        &mut auth,
        None,
        Some(SettingScopeIdentifier::Machine),
    )?;
    let mut unconsumed = Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
        validated_nonce.into_single_use_wrapper(),
    ));

    let manifest_meta = read_single_row(
        deps,
        ctx,
        StorageTableId::Settings,
        req.backup_id.to_manifest_key(ctx.schema_version),
        b"restore:read_manifest",
        &mut unconsumed,
    )
    .await?;
    let Some(manifest_view) = manifest_meta else {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupNotFound,
                schema_version: Some(ctx.schema_version),
            },
            unconsumed.take(),
        ));
    };
    let manifest = match decode_backup_manifest_row(&manifest_view) {
        Ok(m) => m,
        Err(cause) => {
            return Err(ctx.local_error(
                None,
                Some(StorageTableId::Settings),
                cause,
                unconsumed.take(),
            ));
        }
    };
    if manifest.storage_schema_version != ctx.schema_version {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::UnsupportedBackupSchemaVersion,
                schema_version: Some(manifest.storage_schema_version),
            },
            unconsumed.take(),
        ));
    }

    let (chunk_start, chunk_end) = backup_chunk_range_bounds(ctx.schema_version, req.backup_id);
    let raw_chunks = range_scan_rows(
        deps,
        ctx,
        RangeScanParams {
            table_id: StorageTableId::Settings,
            start_key: chunk_start,
            end_key: chunk_end,
            max_total: usize::from(MAX_BACKUP_CHUNKS_PER_DOCUMENT).saturating_add(1),
            label_prefix: "restore:scan_chunks",
        },
        &mut unconsumed,
    )
    .await?;
    if raw_chunks.len() != usize::from(manifest.chunk_count) {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                schema_version: Some(ctx.schema_version),
            },
            unconsumed.take(),
        ));
    }

    let mut reassembled = String::with_capacity(usize::try_from(manifest.total_bytes).unwrap_or(0));
    for (idx, (_key, meta)) in raw_chunks.iter().enumerate() {
        let decoded_chunk = match decode_backup_chunk_row(meta) {
            Ok(c) => c,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::Settings),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        let expected_idx = u16::try_from(idx).unwrap_or(u16::MAX);
        if decoded_chunk.backup_id != req.backup_id || decoded_chunk.chunk_index != expected_idx {
            return Err(ctx.local_error(
                None,
                Some(StorageTableId::Settings),
                SettingsLocalRefusalCause::BackupRestoreRefused {
                    kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                    schema_version: Some(ctx.schema_version),
                },
                unconsumed.take(),
            ));
        }
        reassembled.push_str(&decoded_chunk.payload);
    }
    let expected_len = usize::try_from(manifest.total_bytes).unwrap_or(usize::MAX);
    if reassembled.len() != expected_len {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                schema_version: Some(ctx.schema_version),
            },
            unconsumed.take(),
        ));
    }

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
    let validated_again = ValidatedPresenceConfirmationNonce::try_new(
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
                validated_again.into_single_use_wrapper(),
            )),
        ));
    };
    let caller = SettingsAdmissionCaller::from_validated(ValidatedSettingsAdmissionCallerParams {
        surface: ctx.surface,
        authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
            principal,
            confirmation_surface,
            presence_nonce: validated_again,
        },
    });
    let import_deps = ImportSettingsDocumentDeps {
        admission_deps: deps.admission_deps,
        admit_settings_mutation: deps.admit_settings_mutation,
    };
    let admitted_doc = (deps.import_document)(
        &import_deps,
        ImportSettingsDocumentParams {
            max_document_bytes: req.max_document_bytes,
            expected_kind: Some(SettingsDocumentKind::Backup),
            admission_params: SettingsAdmissionParams {
                policy_context: auth.policy_context.clone(),
                caller,
            },
        },
        ImportSettingsDocumentPayload::UntrustedBytes(reassembled.into_bytes()),
    )?;
    let parts = admitted_doc.into_parts();
    let mut post_admit_unconsumed = parts
        .presence_nonce
        .map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);

    let mut upsert_ops = Vec::with_capacity(parts.snapshot.entries().len());
    for (&setting, value) in parts.snapshot.entries() {
        let entry = setting.catalogue_entry();
        let rec = StoredSettingRecord {
            setting,
            scope: entry.scope,
            apply_mode: entry.apply_mode,
            schema_version: ctx.schema_version,
            record_version: SettingsStorageRecordVersion::V1,
            is_user_override: true,
            default_value: setting.default_value(),
            effective_value: Some(value.clone()),
            last_changed_surface: ctx.surface,
            last_changed_principal: ctx.principal.clone(),
            updated_at_unix_millis: ctx.timestamp,
        };
        let bytes = match encode_stored_setting_row(&rec) {
            Ok(b) => b,
            Err(cause) => {
                return Err(ctx.local_error(
                    Some(setting),
                    Some(StorageTableId::Settings),
                    cause,
                    post_admit_unconsumed.take(),
                ));
            }
        };
        upsert_ops.push(StorageTableOperationView::UpsertRecord {
            key: active_setting_key(ctx.schema_version, setting),
            record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: ctx.schema_version,
                    acting_principal: ctx.principal.clone(),
                    recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                    canonical_data_bytes: bytes,
                },
            )),
        });
    }

    let existing = load_active_settings(
        deps,
        ctx,
        "restore:scan_existing",
        &mut post_admit_unconsumed,
    )
    .await?;
    let pre_apply_backup_id = persist_pre_apply_backup(
        deps,
        ctx,
        PreApplyBackupParams {
            existing_rows: &existing,
            policy_context: &auth.policy_context,
            max_backup_bytes: req.max_document_bytes,
            label_prefix: "restore:pre_backup",
        },
        &mut post_admit_unconsumed,
    )
    .await?;

    let applied_entry_count = upsert_ops.len();
    let mut ops = Vec::with_capacity(existing.len().saturating_add(applied_entry_count));
    let mut removed_override_count: usize = 0;
    for &existing_setting in existing.keys() {
        if !parts.snapshot.entries().contains_key(&existing_setting) {
            ops.push(StorageTableOperationView::DeleteByKey {
                key: active_setting_key(ctx.schema_version, existing_setting),
            });
            removed_override_count = removed_override_count.saturating_add(1);
        }
    }
    ops.extend(upsert_ops);

    let custody_nonce = match post_admit_unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    commit_batched_ops(
        deps,
        ctx,
        StorageTableId::Settings,
        ops,
        "restore:apply_exact",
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
        setting: None,
        scope: SettingScopeIdentifier::Machine,
        consent_item: None,
        old_value: None,
        new_value: None,
        operation: ConsentTraceOperationKind::RestoreBackup,
        flags: req.consent_flags,
        recorded_at_unix_millis: ctx.timestamp,
    };
    let recorded =
        append_consent_trace_records(deps, ctx, vec![trace], "restore:consent", None).await?;
    let consent_trace_event_id = recorded.first().map_or(placeholder_event, |r| r.event_id);

    Ok(SettingsSnapshotApplyReceipt {
        document_metadata: parts.metadata,
        applied_entry_count,
        removed_override_count,
        pre_apply_backup_id,
        restored_from_backup_id: Some(req.backup_id),
        consent_trace_event_id,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
    })
}
