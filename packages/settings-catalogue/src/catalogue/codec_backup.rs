//! Secret-free V1 JSON encoding, fail-closed decoding, and UTF-8 char-boundary chunking for backup manifests
//! and backup chunks in [`super`].

use serde_json::json;
use storage_port::declaration::{PrincipalScopedMetadataRecordView, StorageSchemaVersion};

use crate::document_codec::{
    SettingsDocumentTimestamp, SettingsDocumentTimestampConstructorParams,
};
use crate::error::{
    SettingsBackupRefusalKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::codec::{parse_stored_object, require_str, require_u64, serialize_bounded_row};
use super::interface::{
    MAX_BACKUP_CHUNK_PAYLOAD_BYTES, MAX_BACKUP_CHUNKS_PER_DOCUMENT, SettingsBackupId,
    SettingsBackupIdConstructorParams, SettingsStorageRecordVersion,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BackupManifestRow {
    pub(super) backup_id: SettingsBackupId,
    pub(super) storage_schema_version: StorageSchemaVersion,
    pub(super) record_version: SettingsStorageRecordVersion,
    pub(super) exported_at_unix_millis: SettingsDocumentTimestamp,
    pub(super) total_bytes: u32,
    pub(super) chunk_count: u16,
    pub(super) entry_count: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BackupChunkRow {
    pub(super) backup_id: SettingsBackupId,
    pub(super) chunk_index: u16,
    pub(super) payload: String,
}

pub(super) fn split_utf8_chunks(text: &str) -> Result<Vec<String>, SettingsLocalRefusalCause> {
    if text.is_empty() {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::EmptyDocument,
            setting: None,
        });
    }
    let mut chunks: Vec<String> = Vec::new();
    let mut start: usize = 0;
    while start < text.len() {
        let max_end = start
            .saturating_add(MAX_BACKUP_CHUNK_PAYLOAD_BYTES)
            .min(text.len());
        let mut end = max_end;
        while end > start && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        if end == start {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            });
        }
        let Some(slice) = text.get(start..end) else {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            });
        };
        chunks.push(slice.to_owned());
        if chunks.len() > usize::from(MAX_BACKUP_CHUNKS_PER_DOCUMENT) {
            return Err(SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: text.len(),
                max_bytes: crate::declaration::MAX_SETTINGS_DOCUMENT_BYTES,
            });
        }
        start = end;
    }
    Ok(chunks)
}

pub(super) fn encode_backup_manifest_row(
    manifest: &BackupManifestRow,
) -> Result<Vec<u8>, SettingsLocalRefusalCause> {
    let payload = json!({
        "record_version": manifest.record_version.name(),
        "backup_id": manifest.backup_id.get(),
        "storage_schema_version": manifest.storage_schema_version.name(),
        "exported_at_unix_millis": manifest.exported_at_unix_millis.unix_millis(),
        "total_bytes": manifest.total_bytes,
        "chunk_count": manifest.chunk_count,
        "entry_count": manifest.entry_count,
    });
    serialize_bounded_row(&payload)
}

fn map_backup_parse_error(
    cause: SettingsLocalRefusalCause,
    schema_version: StorageSchemaVersion,
) -> SettingsLocalRefusalCause {
    match cause {
        SettingsLocalRefusalCause::SecretMaterialRefused { .. }
        | SettingsLocalRefusalCause::ForbiddenSetting { .. }
        | SettingsLocalRefusalCause::ProtocolFixedOverride { .. } => cause,
        SettingsLocalRefusalCause::DeclarationValidation { .. }
        | SettingsLocalRefusalCause::ConstraintViolation { .. }
        | SettingsLocalRefusalCause::CoincidingStoreRoots { .. }
        | SettingsLocalRefusalCause::ControlPrincipalRequired { .. }
        | SettingsLocalRefusalCause::LocalPresenceRequired { .. }
        | SettingsLocalRefusalCause::CacheOnlyModeConflict { .. }
        | SettingsLocalRefusalCause::ReservedUnavailableConsentItem { .. }
        | SettingsLocalRefusalCause::DocumentCeilingExceeded { .. }
        | SettingsLocalRefusalCause::UnsupportedDocumentVersion { .. }
        | SettingsLocalRefusalCause::DocumentParseFailure { .. }
        | SettingsLocalRefusalCause::BackupRestoreRefused { .. }
        | SettingsLocalRefusalCause::MigrationPlanRefused { .. } => {
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                schema_version: Some(schema_version),
            }
        }
    }
}

pub(super) fn decode_backup_manifest_row(
    view: &PrincipalScopedMetadataRecordView,
) -> Result<BackupManifestRow, SettingsLocalRefusalCause> {
    let malformed = || SettingsLocalRefusalCause::BackupRestoreRefused {
        kind: SettingsBackupRefusalKind::BackupRecordMalformed,
        schema_version: Some(view.record_schema_version),
    };
    let map = parse_stored_object(&view.canonical_data_bytes)
        .map_err(|cause| map_backup_parse_error(cause, view.record_schema_version))?;
    let version_str = require_str(&map, "record_version").map_err(|_| malformed())?;
    let record_version =
        SettingsStorageRecordVersion::try_from_name(version_str).map_err(|_| malformed())?;
    let schema_str = require_str(&map, "storage_schema_version").map_err(|_| malformed())?;
    let storage_schema_version = StorageSchemaVersion::try_from_name(schema_str).map_err(|_| {
        SettingsLocalRefusalCause::BackupRestoreRefused {
            kind: SettingsBackupRefusalKind::UnsupportedBackupSchemaVersion,
            schema_version: None,
        }
    })?;
    let backup_id_u64 = require_u64(&map, "backup_id").map_err(|_| malformed())?;
    let backup_id =
        SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: backup_id_u64 })
            .map_err(|_| malformed())?;
    let exported_raw = require_u64(&map, "exported_at_unix_millis").map_err(|_| malformed())?;
    let exported_at_unix_millis =
        SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
            unix_millis: exported_raw,
        })
        .map_err(|_| malformed())?;
    let total_bytes_u64 = require_u64(&map, "total_bytes").map_err(|_| malformed())?;
    let total_bytes = u32::try_from(total_bytes_u64).map_err(|_| malformed())?;
    let chunk_count_u64 = require_u64(&map, "chunk_count").map_err(|_| malformed())?;
    let chunk_count = u16::try_from(chunk_count_u64).map_err(|_| malformed())?;
    if chunk_count == 0 || chunk_count > MAX_BACKUP_CHUNKS_PER_DOCUMENT {
        return Err(malformed());
    }
    let entry_count_u64 = require_u64(&map, "entry_count").map_err(|_| malformed())?;
    let entry_count = u16::try_from(entry_count_u64).map_err(|_| malformed())?;
    Ok(BackupManifestRow {
        backup_id,
        storage_schema_version,
        record_version,
        exported_at_unix_millis,
        total_bytes,
        chunk_count,
        entry_count,
    })
}

pub(super) fn encode_backup_chunk_row(
    chunk: &BackupChunkRow,
) -> Result<Vec<u8>, SettingsLocalRefusalCause> {
    let payload = json!({
        "record_version": SettingsStorageRecordVersion::V1.name(),
        "backup_id": chunk.backup_id.get(),
        "chunk_index": chunk.chunk_index,
        "payload": chunk.payload,
    });
    serialize_bounded_row(&payload)
}

pub(super) fn decode_backup_chunk_row(
    view: &PrincipalScopedMetadataRecordView,
) -> Result<BackupChunkRow, SettingsLocalRefusalCause> {
    let malformed = || SettingsLocalRefusalCause::BackupRestoreRefused {
        kind: SettingsBackupRefusalKind::BackupRecordMalformed,
        schema_version: Some(view.record_schema_version),
    };
    let map = parse_stored_object(&view.canonical_data_bytes)
        .map_err(|cause| map_backup_parse_error(cause, view.record_schema_version))?;
    let version_str = require_str(&map, "record_version").map_err(|_| malformed())?;
    let _record_version =
        SettingsStorageRecordVersion::try_from_name(version_str).map_err(|_| malformed())?;
    let backup_id_u64 = require_u64(&map, "backup_id").map_err(|_| malformed())?;
    let backup_id =
        SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: backup_id_u64 })
            .map_err(|_| malformed())?;
    let chunk_idx_u64 = require_u64(&map, "chunk_index").map_err(|_| malformed())?;
    let chunk_index = u16::try_from(chunk_idx_u64).map_err(|_| malformed())?;
    let payload = require_str(&map, "payload")
        .map_err(|_| malformed())?
        .to_owned();
    Ok(BackupChunkRow {
        backup_id,
        chunk_index,
        payload,
    })
}
