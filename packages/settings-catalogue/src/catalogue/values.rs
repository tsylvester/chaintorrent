//! Constructors, accessors, `Display`/`Debug` formatters, and deterministic `64`-byte `Bytes64Key` storage
//! key encoders for [`SettingsBackupId`], [`ConsentTraceEventId`], [`ConsentTraceInput`], and
//! [`SettingsCatalogueParams`] in [`super`].

use std::fmt::{Debug, Display, Formatter};
use std::num::NonZeroU64;

use storage_port::declaration::{STORAGE_BYTES64_WIDTH, StorageSchemaVersion, StorageTableKeyView};

use crate::admission::SettingValue;
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
};
use crate::document_codec::SettingsDocumentTimestamp;
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::interface::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceEventIdConstructorParams,
    ConsentTraceEventIdReturn, ConsentTraceInput, ConsentTraceInputConstructorParams,
    ConsentTraceInputReturn, SettingsBackupId, SettingsBackupIdConstructorParams,
    SettingsBackupIdReturn, SettingsCatalogueParams, SettingsStorageKeyNamespace,
    ValidatedConsentTraceEventIdParams, ValidatedSettingsBackupIdParams,
};

fn unexpected_field_type_error() -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        },
        context: None,
        unconsumed_single_use_input: None,
    })
}

fn value_domain_mismatch_error(setting: SettingIdentifier) -> SettingsCatalogueError {
    let expected = setting.catalogue_entry().value_domain;
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::ValueDomainMismatch,
            expected_domain: Some(expected),
            bound_field: None,
        },
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: SettingsCatalogueFailureScope::Setting(setting),
                surface: None,
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
            },
        )),
        unconsumed_single_use_input: None,
    })
}

impl SettingsBackupId {
    /// Validates a non-zero monotonic backup identifier (`>= 1`) at the boundary (`ST-03`, `ST-04`).
    pub fn try_new(params: SettingsBackupIdConstructorParams) -> SettingsBackupIdReturn {
        let Some(id) = NonZeroU64::new(params.id) else {
            return Err(unexpected_field_type_error());
        };
        Ok(Self { id })
    }

    /// Infallibly constructs a [`SettingsBackupId`] from a validated [`NonZeroU64`].
    #[must_use]
    pub const fn from_nonzero(params: ValidatedSettingsBackupIdParams) -> Self {
        Self { id: params.id }
    }

    /// Returns the underlying non-zero backup identifier as `u64`.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.id.get()
    }

    /// Returns the underlying [`NonZeroU64`].
    #[must_use]
    pub const fn nonzero(self) -> NonZeroU64 {
        self.id
    }

    /// Computes the next monotonic backup identifier via checked addition, returning `None` on overflow at `u64::MAX`.
    #[must_use]
    pub fn checked_next(self) -> Option<Self> {
        let next = self.id.get().checked_add(1)?;
        NonZeroU64::new(next).map(|id| Self { id })
    }

    /// Encodes the deterministic `64`-byte `BackupManifest` key (`[2, schema_version, backup_id_be_8, 0..0]`).
    #[must_use]
    pub fn to_manifest_key(self, schema_version: StorageSchemaVersion) -> StorageTableKeyView {
        let mut bytes = [0_u8; STORAGE_BYTES64_WIDTH];
        bytes[0] = SettingsStorageKeyNamespace::BackupManifest.wire_code();
        bytes[1] = schema_version.wire_code();
        bytes[2..10].copy_from_slice(&self.id.get().to_be_bytes());
        StorageTableKeyView::Bytes64Key(bytes)
    }

    /// Encodes the deterministic `64`-byte `BackupChunk` key (`[3, schema_version, backup_id_be_8, chunk_index_be_2, 0..0]`).
    #[must_use]
    pub fn to_chunk_key(
        self,
        schema_version: StorageSchemaVersion,
        chunk_index: u16,
    ) -> StorageTableKeyView {
        let mut bytes = [0_u8; STORAGE_BYTES64_WIDTH];
        bytes[0] = SettingsStorageKeyNamespace::BackupChunk.wire_code();
        bytes[1] = schema_version.wire_code();
        bytes[2..10].copy_from_slice(&self.id.get().to_be_bytes());
        bytes[10..12].copy_from_slice(&chunk_index.to_be_bytes());
        StorageTableKeyView::Bytes64Key(bytes)
    }
}

impl Display for SettingsBackupId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.id.get())
    }
}

impl ConsentTraceEventId {
    /// Validates a chronologically ordered `consent_trace` event identifier (`sequence >= 1`, `ST-03`, `SI-19`).
    pub fn try_new(params: ConsentTraceEventIdConstructorParams) -> ConsentTraceEventIdReturn {
        let Some(sequence) = NonZeroU64::new(params.sequence) else {
            return Err(unexpected_field_type_error());
        };
        Ok(Self {
            recorded_at_unix_millis: params.recorded_at_unix_millis,
            sequence,
        })
    }

    /// Infallibly constructs a [`ConsentTraceEventId`] from validated components.
    #[must_use]
    pub const fn from_validated(params: ValidatedConsentTraceEventIdParams) -> Self {
        Self {
            recorded_at_unix_millis: params.recorded_at_unix_millis,
            sequence: params.sequence,
        }
    }

    /// Returns the validated caller-supplied Unix millisecond timestamp.
    #[must_use]
    pub const fn recorded_at_unix_millis(self) -> SettingsDocumentTimestamp {
        self.recorded_at_unix_millis
    }

    /// Returns the non-zero monotonic event sequence as `u64`.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence.get()
    }

    /// Encodes the deterministic chronological `64`-byte `ConsentTraceEntry` key
    /// (`[4, schema_version, unix_millis_be_8, sequence_be_8, 0..0]`).
    #[must_use]
    pub fn to_storage_key(self, schema_version: StorageSchemaVersion) -> StorageTableKeyView {
        let mut bytes = [0_u8; STORAGE_BYTES64_WIDTH];
        bytes[0] = SettingsStorageKeyNamespace::ConsentTraceEntry.wire_code();
        bytes[1] = schema_version.wire_code();
        bytes[2..10].copy_from_slice(&self.recorded_at_unix_millis.unix_millis().to_be_bytes());
        bytes[10..18].copy_from_slice(&self.sequence.get().to_be_bytes());
        StorageTableKeyView::Bytes64Key(bytes)
    }
}

impl Display for ConsentTraceEventId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}",
            self.recorded_at_unix_millis.unix_millis(),
            self.sequence.get()
        )
    }
}

impl ConsentTraceInput {
    /// Validates explicit `consent_trace` input enforcing reserved `AccountLink` non-actability (`SI-19`)
    /// and strict coherence across `consent_item`, `setting`, `scope`, and typed `SettingValue` domains (`ST-03`).
    pub fn try_new(params: ConsentTraceInputConstructorParams) -> ConsentTraceInputReturn {
        if params.consent_item == ConsentItemIdentifier::AccountLink && params.flags.acted {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                        setting: SettingIdentifier::ConsentWebsiteAccountLink,
                        consent_item: ConsentItemIdentifier::AccountLink,
                    },
                    context: Some(SettingsCatalogueFailureContext::from_scope(
                        ScopedSettingsCatalogueFailureContextParams {
                            scope: SettingsCatalogueFailureScope::Setting(
                                SettingIdentifier::ConsentWebsiteAccountLink,
                            ),
                            surface: None,
                            consent_operation: Some(params.operation),
                            table_id: None,
                            stage_idempotency_key: None,
                            fencing_token: None,
                        },
                    )),
                    unconsumed_single_use_input: None,
                },
            ));
        }

        let expected_setting = params.consent_item.linked_setting();
        if params.setting != expected_setting {
            return match params.setting.or(expected_setting) {
                Some(setting) => Err(value_domain_mismatch_error(setting)),
                None => Err(unexpected_field_type_error()),
            };
        }

        match params.setting {
            Some(setting) => {
                let entry = setting.catalogue_entry();
                if params.scope != entry.scope {
                    return Err(value_domain_mismatch_error(setting));
                }
                if let Some(old_val) = params.old_value.as_ref()
                    && old_val.value_domain() != entry.value_domain
                {
                    return Err(value_domain_mismatch_error(setting));
                }
                if let Some(new_val) = params.new_value.as_ref()
                    && new_val.value_domain() != entry.value_domain
                {
                    return Err(value_domain_mismatch_error(setting));
                }
            }
            None => {
                if params.old_value.is_some() || params.new_value.is_some() {
                    return Err(unexpected_field_type_error());
                }
            }
        }

        Ok(Self {
            operation: params.operation,
            setting: params.setting,
            scope: params.scope,
            consent_item: params.consent_item,
            old_value: params.old_value,
            new_value: params.new_value,
            flags: params.flags,
        })
    }

    /// Returns the audited [`ConsentTraceOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> ConsentTraceOperationKind {
        self.operation
    }

    /// Returns the optional linked [`SettingIdentifier`].
    #[must_use]
    pub const fn setting(&self) -> Option<SettingIdentifier> {
        self.setting
    }

    /// Returns the authoritative [`SettingScopeIdentifier`].
    #[must_use]
    pub const fn scope(&self) -> SettingScopeIdentifier {
        self.scope
    }

    /// Returns the target `SI-19`/`SI-20` [`ConsentItemIdentifier`].
    #[must_use]
    pub const fn consent_item(&self) -> ConsentItemIdentifier {
        self.consent_item
    }

    /// Borrows the optional prior [`SettingValue`].
    #[must_use]
    pub const fn old_value(&self) -> Option<&SettingValue> {
        self.old_value.as_ref()
    }

    /// Borrows the optional replacement [`SettingValue`].
    #[must_use]
    pub const fn new_value(&self) -> Option<&SettingValue> {
        self.new_value.as_ref()
    }

    /// Returns the [`ConsentDisclosureFlags`].
    #[must_use]
    pub const fn flags(&self) -> ConsentDisclosureFlags {
        self.flags
    }
}

impl Debug for SettingsCatalogueParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SettingsCatalogueParams")
            .field("storage_identifier", &self.storage_identifier)
            .field("schema_version", &self.schema_version)
            .field("principal_id_form", &self.principal_id_form)
            .field("idempotency_key", &self.idempotency_key)
            .field("fencing_token", &self.fencing_token)
            .field("timestamp_form", &self.timestamp_product.form())
            .field("surface", &self.surface)
            .field("authority_tier", &self.authority_tier)
            .field("has_principal", &self.principal.is_some())
            .field("confirmation_surface", &self.confirmation_surface)
            .field(
                "presence_proof",
                &self
                    .presence_proof
                    .as_ref()
                    .map(SettingsSingleUseRecoveryInput::descriptor),
            )
            .finish()
    }
}

pub(super) fn active_setting_key(
    schema_version: StorageSchemaVersion,
    setting: SettingIdentifier,
) -> StorageTableKeyView {
    let mut bytes = [0_u8; STORAGE_BYTES64_WIDTH];
    bytes[0] = SettingsStorageKeyNamespace::ActiveSettingEntry.wire_code();
    bytes[1] = schema_version.wire_code();
    bytes[2] = setting.wire_code();
    StorageTableKeyView::Bytes64Key(bytes)
}

pub(super) fn namespace_range_bounds(
    namespace: SettingsStorageKeyNamespace,
    schema_version: StorageSchemaVersion,
) -> (StorageTableKeyView, StorageTableKeyView) {
    let mut start = [0_u8; STORAGE_BYTES64_WIDTH];
    start[0] = namespace.wire_code();
    start[1] = schema_version.wire_code();
    let mut end = [0xFF_u8; STORAGE_BYTES64_WIDTH];
    end[0] = namespace.wire_code();
    end[1] = schema_version.wire_code();
    (
        StorageTableKeyView::Bytes64Key(start),
        StorageTableKeyView::Bytes64Key(end),
    )
}

pub(super) fn backup_chunk_range_bounds(
    schema_version: StorageSchemaVersion,
    backup_id: SettingsBackupId,
) -> (StorageTableKeyView, StorageTableKeyView) {
    let mut start = [0_u8; STORAGE_BYTES64_WIDTH];
    start[0] = SettingsStorageKeyNamespace::BackupChunk.wire_code();
    start[1] = schema_version.wire_code();
    start[2..10].copy_from_slice(&backup_id.get().to_be_bytes());
    let mut end = [0xFF_u8; STORAGE_BYTES64_WIDTH];
    end[0] = SettingsStorageKeyNamespace::BackupChunk.wire_code();
    end[1] = schema_version.wire_code();
    end[2..10].copy_from_slice(&backup_id.get().to_be_bytes());
    (
        StorageTableKeyView::Bytes64Key(start),
        StorageTableKeyView::Bytes64Key(end),
    )
}

pub(super) fn consent_timestamp_range_bounds(
    schema_version: StorageSchemaVersion,
    timestamp: SettingsDocumentTimestamp,
) -> (StorageTableKeyView, StorageTableKeyView) {
    let mut start = [0_u8; STORAGE_BYTES64_WIDTH];
    start[0] = SettingsStorageKeyNamespace::ConsentTraceEntry.wire_code();
    start[1] = schema_version.wire_code();
    start[2..10].copy_from_slice(&timestamp.unix_millis().to_be_bytes());
    let mut end = [0xFF_u8; STORAGE_BYTES64_WIDTH];
    end[0] = SettingsStorageKeyNamespace::ConsentTraceEntry.wire_code();
    end[1] = schema_version.wire_code();
    end[2..10].copy_from_slice(&timestamp.unix_millis().to_be_bytes());
    (
        StorageTableKeyView::Bytes64Key(start),
        StorageTableKeyView::Bytes64Key(end),
    )
}

pub(super) fn increment_bytes64_key(
    bytes: [u8; STORAGE_BYTES64_WIDTH],
) -> Option<[u8; STORAGE_BYTES64_WIDTH]> {
    let mut next = bytes;
    let mut idx = STORAGE_BYTES64_WIDTH;
    while idx > 0 {
        idx = idx.checked_sub(1)?;
        if let Some(val) = next[idx].checked_add(1) {
            next[idx] = val;
            return Some(next);
        }
        next[idx] = 0;
    }
    None
}
