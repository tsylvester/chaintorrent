//! Implementations for `SettingsDocumentByteCeiling`, `SettingsDocumentTimestamp`, `AdmittedSettingsDocument`, `AdmittedSettingsDocumentParts`, and `ImportSettingsDocumentParams` in [`super`].

use std::fmt::{Debug, Formatter};
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::admission::{AdmittedSettingsSnapshot, ValidatedStoreRootSet};
use crate::declaration::{
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_SETTINGS_DOCUMENT_BYTES, SettingsBoundFieldKind,
    SettingsDeclarationError,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::interface::{
    AdmittedSettingsDocument, AdmittedSettingsDocumentParts, DocumentCeilingFromIntakeBoundsParams,
    DocumentCeilingPresetParams, ImportSettingsDocumentParams, SettingsDocumentByteCeiling,
    SettingsDocumentByteCeilingConstructorParams, SettingsDocumentByteCeilingReturn,
    SettingsDocumentMetadata, SettingsDocumentTimestamp,
    SettingsDocumentTimestampConstructorParams, SettingsDocumentTimestampReturn,
    ValidatedSettingsDocumentTimestampParams,
};

const _: () = assert!(MIN_ISSUED_AT_UNIX_MILLIS == 1);

impl SettingsDocumentByteCeiling {
    /// Admits a pre-parse JSON settings document ceiling bounded to `MIN_SETTINGS_DOCUMENT_BYTES..=MAX_SETTINGS_DOCUMENT_BYTES` (`XA-01`, `ST-03`).
    pub fn try_new(
        params: SettingsDocumentByteCeilingConstructorParams,
    ) -> SettingsDocumentByteCeilingReturn {
        if params.max_bytes < MIN_SETTINGS_DOCUMENT_BYTES {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::DeclarationValidation {
                        source: SettingsDeclarationError::BoundBelowMinimum {
                            field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                            actual: u64::from(params.max_bytes),
                            min_allowed: u64::from(MIN_SETTINGS_DOCUMENT_BYTES),
                        },
                    },
                    context: None,
                    unconsumed_single_use_input: None,
                },
            ));
        }
        if params.max_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::DeclarationValidation {
                        source: SettingsDeclarationError::BoundExceedsMaximum {
                            field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                            actual: u64::from(params.max_bytes),
                            max_allowed: u64::from(MAX_SETTINGS_DOCUMENT_BYTES),
                        },
                    },
                    context: None,
                    unconsumed_single_use_input: None,
                },
            ));
        }
        Ok(Self {
            max_bytes: params.max_bytes,
        })
    }

    /// Infallibly projects `bounds.settings_document_max_bytes()` into a validated ceiling with zero runtime checks.
    #[must_use]
    pub const fn from_pre_parse_intake_bounds(
        params: DocumentCeilingFromIntakeBoundsParams,
    ) -> Self {
        Self {
            max_bytes: params.bounds.settings_document_max_bytes(),
        }
    }

    /// Infallibly projects a closed [`super::SettingsDocumentCeilingPreset`] into a validated ceiling with zero runtime checks.
    #[must_use]
    pub const fn from_preset(params: DocumentCeilingPresetParams) -> Self {
        Self {
            max_bytes: params.preset.max_bytes(),
        }
    }

    /// Returns the validated maximum pre-parse document byte count.
    #[must_use]
    pub const fn max_bytes(self) -> u32 {
        self.max_bytes
    }
}

impl SettingsDocumentTimestamp {
    /// Admits a non-zero caller-supplied Unix millisecond timestamp (`>= MIN_ISSUED_AT_UNIX_MILLIS`, `XA-01`, `ST-03`).
    pub fn try_new(
        params: SettingsDocumentTimestampConstructorParams,
    ) -> SettingsDocumentTimestampReturn {
        let Some(unix_millis) = NonZeroU64::new(params.unix_millis) else {
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::DocumentParseFailure {
                        kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                        setting: None,
                    },
                    context: None,
                    unconsumed_single_use_input: None,
                },
            ));
        };
        Ok(Self { unix_millis })
    }

    /// Infallibly wraps a validated [`NonZeroU64`] Unix millisecond timestamp with zero runtime checks.
    #[must_use]
    pub const fn from_nonzero(params: ValidatedSettingsDocumentTimestampParams) -> Self {
        Self {
            unix_millis: params.unix_millis,
        }
    }

    /// Returns the timestamp in Unix milliseconds (`>= 1`).
    #[must_use]
    pub const fn unix_millis(self) -> u64 {
        self.unix_millis.get()
    }

    /// Returns the underlying [`NonZeroU64`] timestamp.
    #[must_use]
    pub const fn nonzero_unix_millis(self) -> NonZeroU64 {
        self.unix_millis
    }
}

impl AdmittedSettingsDocument {
    /// Returns the validated document envelope metadata.
    #[must_use]
    pub const fn metadata(&self) -> SettingsDocumentMetadata {
        self.metadata
    }

    /// Borrows the admitted full settings snapshot.
    #[must_use]
    pub const fn admitted_snapshot(&self) -> &AdmittedSettingsSnapshot {
        &self.snapshot
    }

    /// Borrows the effective validated pairwise-distinct six-store-root set.
    #[must_use]
    pub const fn effective_store_roots(&self) -> &ValidatedStoreRootSet {
        &self.effective_store_roots
    }

    /// Returns the effective `PCN-CACHE-ONLY-MODE` state after applying this document.
    #[must_use]
    pub const fn effective_cache_only_mode(&self) -> bool {
        self.effective_cache_only_mode
    }

    /// Returns `true` when applying this document requires a daemon restart.
    #[must_use]
    pub const fn requires_daemon_restart(&self) -> bool {
        self.requires_daemon_restart
    }

    /// Returns `true` when applying this document requires an `ST-02` store-root migration job.
    #[must_use]
    pub const fn requires_migration_job(&self) -> bool {
        self.requires_migration_job
    }

    /// Returns `true` when an unconsumed move-only `XA-02` presence confirmation nonce is attached.
    #[must_use]
    pub const fn has_presence_nonce(&self) -> bool {
        self.presence_nonce.is_some()
    }

    /// Consumes this admitted document and moves every owned field into [`AdmittedSettingsDocumentParts`].
    #[must_use]
    pub fn into_parts(self) -> AdmittedSettingsDocumentParts {
        AdmittedSettingsDocumentParts {
            metadata: self.metadata,
            snapshot: self.snapshot,
            effective_store_roots: self.effective_store_roots,
            effective_cache_only_mode: self.effective_cache_only_mode,
            requires_daemon_restart: self.requires_daemon_restart,
            requires_migration_job: self.requires_migration_job,
            presence_nonce: self.presence_nonce,
        }
    }
}

impl Debug for AdmittedSettingsDocument {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedSettingsDocument")
            .field("metadata", &self.metadata)
            .field("snapshot", &self.snapshot)
            .field("effective_store_roots", &self.effective_store_roots)
            .field("effective_cache_only_mode", &self.effective_cache_only_mode)
            .field("requires_daemon_restart", &self.requires_daemon_restart)
            .field("requires_migration_job", &self.requires_migration_job)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AdmittedSettingsDocument {
    fn eq(&self, other: &Self) -> bool {
        self.metadata == other.metadata
            && self.snapshot == other.snapshot
            && self.effective_store_roots == other.effective_store_roots
            && self.effective_cache_only_mode == other.effective_cache_only_mode
            && self.requires_daemon_restart == other.requires_daemon_restart
            && self.requires_migration_job == other.requires_migration_job
            && self.presence_nonce == other.presence_nonce
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AdmittedSettingsDocument {}

impl Debug for AdmittedSettingsDocumentParts {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedSettingsDocumentParts")
            .field("metadata", &self.metadata)
            .field("snapshot", &self.snapshot)
            .field("effective_store_roots", &self.effective_store_roots)
            .field("effective_cache_only_mode", &self.effective_cache_only_mode)
            .field("requires_daemon_restart", &self.requires_daemon_restart)
            .field("requires_migration_job", &self.requires_migration_job)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AdmittedSettingsDocumentParts {
    fn eq(&self, other: &Self) -> bool {
        self.metadata == other.metadata
            && self.snapshot == other.snapshot
            && self.effective_store_roots == other.effective_store_roots
            && self.effective_cache_only_mode == other.effective_cache_only_mode
            && self.requires_daemon_restart == other.requires_daemon_restart
            && self.requires_migration_job == other.requires_migration_job
            && self.presence_nonce == other.presence_nonce
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AdmittedSettingsDocumentParts {}

impl Debug for ImportSettingsDocumentParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImportSettingsDocumentParams")
            .field("max_document_bytes", &self.max_document_bytes)
            .field("expected_kind", &self.expected_kind)
            .field("admission_params", &self.admission_params)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ImportSettingsDocumentParams {
    fn eq(&self, other: &Self) -> bool {
        self.max_document_bytes == other.max_document_bytes
            && self.expected_kind == other.expected_kind
            && self.admission_params == other.admission_params
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ImportSettingsDocumentParams {}
