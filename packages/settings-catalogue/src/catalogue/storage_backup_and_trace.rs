//! Pre-apply settings backup persistence and durable chronological `consent_trace` writing helpers in [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use storage_port::declaration::{
    PrincipalScopedMetadataRecordView, StorageTableId, StorageTableOperationView,
    StorageTableRecordView,
};

use crate::admission::{
    AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParams, SettingValue,
    SettingsAdmissionPolicyContext,
};
use crate::declaration::{SettingIdentifier, SettingsDocumentVersion};
use crate::document_codec::{
    EncodedSettingsDocument, EncodedSettingsDocumentConstructorParams, SettingsDocumentByteCeiling,
    SettingsDocumentKind,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsClassifiedErrorCause,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
    StorageSettingsErrorParams,
};

use super::codec::{decode_consent_trace_row, encode_consent_trace_row};
use super::codec_backup::{
    BackupChunkRow, BackupManifestRow, decode_backup_manifest_row, encode_backup_chunk_row,
    encode_backup_manifest_row, split_utf8_chunks,
};
use super::interface::{
    ConsentTraceEventId, ConsentTraceEventIdConstructorParams, ConsentTraceRecord,
    MAX_STORED_BACKUPS_SCAN_LIMIT, SettingsBackupId, SettingsCatalogueDeps,
    SettingsStorageKeyNamespace, SettingsStorageRecordVersion, StoredSettingRecord,
    ValidatedSettingsBackupIdParams,
};
use super::storage_ops::{RangeScanParams, StorageExecContext, range_scan_rows};
use super::storage_write::commit_batched_ops;
use super::values::{consent_timestamp_range_bounds, namespace_range_bounds};

pub(super) struct PreApplyBackupParams<'a> {
    pub(super) existing_rows: &'a BTreeMap<SettingIdentifier, StoredSettingRecord>,
    pub(super) policy_context: &'a SettingsAdmissionPolicyContext,
    pub(super) max_backup_bytes: SettingsDocumentByteCeiling,
    pub(super) label_prefix: &'a str,
}

pub(super) async fn persist_pre_apply_backup(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    params: PreApplyBackupParams<'_>,
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<Option<SettingsBackupId>, SettingsCatalogueError> {
    let mut entries: BTreeMap<SettingIdentifier, SettingValue> = BTreeMap::new();
    for (setting, row) in params.existing_rows {
        if let Some(val) = row.effective_value.as_ref() {
            entries.insert(*setting, val.clone());
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }

    let snapshot =
        match AdmittedSettingsSnapshot::try_new(AdmittedSettingsSnapshotConstructorParams {
            entries,
            policy_context: params.policy_context.clone(),
            surface: ctx.surface,
        }) {
            Ok(s) => s,
            Err(err) => {
                return Err(attach_unconsumed_to_local_error(err, unconsumed.take()));
            }
        };
    let encoded = match EncodedSettingsDocument::try_new(EncodedSettingsDocumentConstructorParams {
        schema_version: SettingsDocumentVersion::V1,
        document_kind: SettingsDocumentKind::Backup,
        exported_at_unix_millis: ctx.timestamp,
        max_document_bytes: params.max_backup_bytes,
        surface: ctx.surface,
        snapshot,
    }) {
        Ok(doc) => doc,
        Err(err) => {
            return Err(attach_unconsumed_to_local_error(err, unconsumed.take()));
        }
    };

    let (start, end) = namespace_range_bounds(
        SettingsStorageKeyNamespace::BackupManifest,
        ctx.schema_version,
    );
    let scan_label = format!("{}:scan_manifests", params.label_prefix);
    let manifests = range_scan_rows(
        deps,
        ctx,
        RangeScanParams {
            table_id: StorageTableId::Settings,
            start_key: start,
            end_key: end,
            max_total: MAX_STORED_BACKUPS_SCAN_LIMIT,
            label_prefix: &scan_label,
        },
        unconsumed,
    )
    .await?;
    let mut max_id: Option<SettingsBackupId> = None;
    for (_key, meta) in manifests {
        let row = match decode_backup_manifest_row(&meta) {
            Ok(decoded) => decoded,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::Settings),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        max_id = Some(match max_id {
            Some(prev) if prev >= row.backup_id => prev,
            Some(_) | None => row.backup_id,
        });
    }
    let next_backup_id = match max_id {
        Some(prev) => match prev.checked_next() {
            Some(next) => next,
            None => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::Settings),
                    SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::SerializationFailed,
                        setting: None,
                    },
                    unconsumed.take(),
                ));
            }
        },
        None => SettingsBackupId::from_nonzero(ValidatedSettingsBackupIdParams {
            id: NonZeroU64::MIN,
        }),
    };

    let chunks = match split_utf8_chunks(encoded.as_str()) {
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
    let (Ok(total_bytes), Ok(chunk_count), Ok(entry_count)) = (
        u32::try_from(encoded.as_bytes().len()),
        u16::try_from(chunks.len()),
        u16::try_from(encoded.entry_count()),
    ) else {
        return Err(ctx.local_error(
            None,
            Some(StorageTableId::Settings),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            },
            unconsumed.take(),
        ));
    };

    let manifest = BackupManifestRow {
        backup_id: next_backup_id,
        storage_schema_version: ctx.schema_version,
        record_version: SettingsStorageRecordVersion::V1,
        exported_at_unix_millis: ctx.timestamp,
        total_bytes,
        chunk_count,
        entry_count,
    };
    let manifest_bytes = match encode_backup_manifest_row(&manifest) {
        Ok(b) => b,
        Err(cause) => {
            return Err(ctx.local_error(
                None,
                Some(StorageTableId::Settings),
                cause,
                unconsumed.take(),
            ));
        }
    };

    let mut ops = Vec::with_capacity(chunks.len().saturating_add(1));
    for (idx, chunk_payload) in chunks.into_iter().enumerate() {
        let Ok(chunk_index) = u16::try_from(idx) else {
            return Err(ctx.local_error(
                None,
                Some(StorageTableId::Settings),
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::SerializationFailed,
                    setting: None,
                },
                unconsumed.take(),
            ));
        };
        let chunk_bytes = match encode_backup_chunk_row(&BackupChunkRow {
            backup_id: next_backup_id,
            chunk_index,
            payload: chunk_payload,
        }) {
            Ok(b) => b,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::Settings),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        ops.push(StorageTableOperationView::UpsertRecord {
            key: next_backup_id.to_chunk_key(ctx.schema_version, chunk_index),
            record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: ctx.schema_version,
                    acting_principal: ctx.principal.clone(),
                    recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                    canonical_data_bytes: chunk_bytes,
                },
            )),
        });
    }
    ops.push(StorageTableOperationView::UpsertRecord {
        key: next_backup_id.to_manifest_key(ctx.schema_version),
        record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
            PrincipalScopedMetadataRecordView {
                record_schema_version: ctx.schema_version,
                acting_principal: ctx.principal.clone(),
                recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                canonical_data_bytes: manifest_bytes,
            },
        )),
    });

    commit_batched_ops(
        deps,
        ctx,
        StorageTableId::Settings,
        ops,
        &format!("{}:write_backup", params.label_prefix),
        None,
    )
    .await
    .map_err(|err| attach_unconsumed_to_storage_or_local(ctx, err, unconsumed.take()))?;

    Ok(Some(next_backup_id))
}

async fn next_consent_sequence(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    label_prefix: &str,
    unconsumed: &mut Option<SettingsSingleUseRecoveryInput>,
) -> Result<u64, SettingsCatalogueError> {
    let (start, end) = consent_timestamp_range_bounds(ctx.schema_version, ctx.timestamp);
    let rows = range_scan_rows(
        deps,
        ctx,
        RangeScanParams {
            table_id: StorageTableId::ConsentTrace,
            start_key: start,
            end_key: end,
            max_total: 256,
            label_prefix,
        },
        unconsumed,
    )
    .await?;
    let mut highest: u64 = 0;
    for (_key, meta) in rows {
        let decoded = match decode_consent_trace_row(&meta) {
            Ok(rec) => rec,
            Err(cause) => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::ConsentTrace),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        if decoded.event_id.sequence() > highest {
            highest = decoded.event_id.sequence();
        }
    }
    highest.checked_add(1).ok_or_else(|| {
        ctx.local_error(
            None,
            Some(StorageTableId::ConsentTrace),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            },
            unconsumed.take(),
        )
    })
}

pub(super) async fn append_consent_trace_records(
    deps: &SettingsCatalogueDeps,
    ctx: &StorageExecContext,
    mut records: Vec<ConsentTraceRecord>,
    label_prefix: &str,
    custody_nonce: Option<SingleUseWrapper>,
) -> Result<Vec<ConsentTraceRecord>, SettingsCatalogueError> {
    if records.is_empty() {
        return Ok(records);
    }
    let mut unconsumed =
        custody_nonce.map(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce);
    let mut next_seq = next_consent_sequence(
        deps,
        ctx,
        &format!("{label_prefix}:seq_scan"),
        &mut unconsumed,
    )
    .await?;
    let mut ops = Vec::with_capacity(records.len());
    for rec in &mut records {
        let event_id = match ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
            recorded_at_unix_millis: ctx.timestamp,
            sequence: next_seq,
        }) {
            Ok(id) => id,
            Err(err) => return Err(attach_unconsumed_to_local_error(err, unconsumed.take())),
        };
        rec.event_id = event_id;
        rec.recorded_at_unix_millis = ctx.timestamp;
        rec.schema_version = ctx.schema_version;
        rec.record_version = SettingsStorageRecordVersion::V1;
        let bytes = match encode_consent_trace_row(rec) {
            Ok(b) => b,
            Err(cause) => {
                return Err(ctx.local_error(
                    rec.setting,
                    Some(StorageTableId::ConsentTrace),
                    cause,
                    unconsumed.take(),
                ));
            }
        };
        ops.push(StorageTableOperationView::UpsertRecord {
            key: event_id.to_storage_key(ctx.schema_version),
            record: StorageTableRecordView::PrincipalScopedMetadata(Box::new(
                PrincipalScopedMetadataRecordView {
                    record_schema_version: ctx.schema_version,
                    acting_principal: ctx.principal.clone(),
                    recorded_at_unix_millis: ctx.timestamp.unix_millis(),
                    canonical_data_bytes: bytes,
                },
            )),
        });
        next_seq = match next_seq.checked_add(1) {
            Some(s) => s,
            None => {
                return Err(ctx.local_error(
                    None,
                    Some(StorageTableId::ConsentTrace),
                    SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::SerializationFailed,
                        setting: None,
                    },
                    unconsumed.take(),
                ));
            }
        };
    }

    let nonce_for_write = match unconsumed.take() {
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(w)) => Some(w),
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(_)) | None => None,
    };
    commit_batched_ops(
        deps,
        ctx,
        StorageTableId::ConsentTrace,
        ops,
        &format!("{label_prefix}:write_consent"),
        nonce_for_write,
    )
    .await?;
    Ok(records)
}

pub(super) fn attach_unconsumed_to_local_error(
    err: SettingsCatalogueError,
    unconsumed: Option<SettingsSingleUseRecoveryInput>,
) -> SettingsCatalogueError {
    let Some(proof) = unconsumed else {
        return err;
    };
    let parts = err.into_parts();
    match parts.cause.classify_cause() {
        SettingsClassifiedErrorCause::Local(local) => {
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: local,
                context: parts.context,
                unconsumed_single_use_input: parts.unconsumed_single_use_input.or(Some(proof)),
            })
        }
        SettingsClassifiedErrorCause::Storage { source, .. } => {
            SettingsCatalogueError::from_storage(StorageSettingsErrorParams {
                source: *source,
                context: parts.context,
            })
        }
    }
}

fn attach_unconsumed_to_storage_or_local(
    ctx: &StorageExecContext,
    err: SettingsCatalogueError,
    unconsumed: Option<SettingsSingleUseRecoveryInput>,
) -> SettingsCatalogueError {
    let Some(proof) = unconsumed else {
        return err;
    };
    let parts = err.into_parts();
    match parts.cause.classify_cause() {
        SettingsClassifiedErrorCause::Local(local) => {
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: local,
                context: parts.context,
                unconsumed_single_use_input: parts.unconsumed_single_use_input.or(Some(proof)),
            })
        }
        SettingsClassifiedErrorCause::Storage { table_id, source } => ctx.map_storage_error(
            parts.context.and_then(|c| c.setting()),
            table_id.unwrap_or(StorageTableId::Settings),
            *source,
            Some(proof),
        ),
    }
}
