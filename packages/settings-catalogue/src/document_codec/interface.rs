//! Public interface surface for [`super`] declaring local schema-envelope, secret-scan, and nesting bounds,
//! named two-arm return and standalone function aliases, closed-set document-codec identifiers, validated
//! byte-ceiling, timestamp, metadata, encoded-document, and move-only admitted-document types, and four-slot
//! standalone import contract types (`ST-03`, `ST-04`, `ST-08`, `IC-04`, `XA-01`).

use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::admission::{
    AdmitSettingsMutationFn, AdmittedSettingsSnapshot, SettingsAdmissionDeps,
    SettingsAdmissionParams, ValidatedStoreRootSet,
};
use crate::declaration::{
    PreParseIntakeBoundsConfig, SettingsDocumentVersion, SettingsSurfaceIdentifier,
};
use crate::error::SettingsCatalogueError;

/// Exact cardinality of [`SettingsDocumentV1Field::ALL`] (`"schema_version"`, `"document_kind"`, `"exported_at_unix_millis"`, `"entries"`).
pub const SETTINGS_DOCUMENT_V1_TOP_LEVEL_FIELD_COUNT: usize = 4;

/// Exact cardinality of [`SettingsDocumentEntryField::ALL`] (`"key"`, `"value"`).
pub const SETTINGS_DOCUMENT_V1_ENTRY_FIELD_COUNT: usize = 2;

/// Standard interactive pre-parse JSON document byte ceiling preset (`64 KiB`, `XA-01`).
pub const STANDARD_SETTINGS_DOCUMENT_BYTES: u32 = 65_536;

/// Maximum iterative worklist JSON nesting depth permitted during secret-free scanning (`16`, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_JSON_DEPTH: usize = 16;

/// Maximum total visited JSON nodes permitted per iterative secret-free scan pass (`16_384`, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_SCAN_NODES: usize = 16_384;

/// Embedded PEM private-key markers refused inside JSON strings during secret-free encoding and import (`ST-04`, `ST-08`).
pub const SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS: [&str; 6] = [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

/// Two-arm boundary admission outcome for [`SettingsDocumentKind`].
pub type SettingsDocumentKindAdmissionReturn = Result<SettingsDocumentKind, SettingsCatalogueError>;

/// Two-arm boundary admission outcome for [`SettingsDocumentV1Field`].
pub type SettingsDocumentV1FieldAdmissionReturn =
    Result<SettingsDocumentV1Field, SettingsCatalogueError>;

/// Two-arm boundary admission outcome for [`SettingsDocumentEntryField`].
pub type SettingsDocumentEntryFieldAdmissionReturn =
    Result<SettingsDocumentEntryField, SettingsCatalogueError>;

/// Two-arm boundary admission outcome for [`SettingsDocumentCeilingPreset`].
pub type SettingsDocumentCeilingPresetAdmissionReturn =
    Result<SettingsDocumentCeilingPreset, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`SettingsDocumentByteCeiling::try_new`].
pub type SettingsDocumentByteCeilingReturn =
    Result<SettingsDocumentByteCeiling, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`SettingsDocumentTimestamp::try_new`].
pub type SettingsDocumentTimestampReturn =
    Result<SettingsDocumentTimestamp, SettingsCatalogueError>;

/// Two-arm constructor outcome for [`EncodedSettingsDocument::try_new`].
pub type EncodedSettingsDocumentReturn = Result<EncodedSettingsDocument, SettingsCatalogueError>;

/// Two-arm outcome returned by [`super::import_settings_document`].
pub type ImportSettingsDocumentReturn = Result<AdmittedSettingsDocument, SettingsCatalogueError>;

/// Standalone four-slot function signature for [`super::import_settings_document`].
pub type ImportSettingsDocumentFn = fn(
    &ImportSettingsDocumentDeps,
    ImportSettingsDocumentParams,
    ImportSettingsDocumentPayload,
) -> ImportSettingsDocumentReturn;

/// Closed document kind distinguishing pre-apply backups from portable cross-machine exports (`ST-04`).
///
/// # Examples
///
/// ```
/// // Covers: ST-04@v2, IC-04, XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-WIRE-CODE-AND-PRESET-BYTES, BRANCH-IDENTIFIER-ADMISSION-VALID, BRANCH-IDENTIFIER-ADMISSION-UNKNOWN
/// // Contract: SettingsDocumentKind enumerates Backup and Export in strictly ascending Ord and nonzero wire_code order, round-trips canonical names and wire codes, and refuses unknown spellings or zero wire codes fail-closed.
/// // Arrange: SettingsDocumentKind::ALL, valid name "export", valid wire code 1, and invalid inputs "unknown" and 0.
/// // Act: inspect name(), wire_code(), try_from_name(), and try_from_wire_code().
/// // Assert: ALL is strictly ordered with codes 1..=2, valid inputs return Ok, and unknown inputs return InvalidIdentifierSpelling.
/// use settings_catalogue::document_codec::SettingsDocumentKind;
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsDocumentParseFailureKind,
/// };
///
/// // Arrange
/// let all = SettingsDocumentKind::ALL;
///
/// // Act
/// let admitted_name = SettingsDocumentKind::try_from_name("export")?;
/// let admitted_code = SettingsDocumentKind::try_from_wire_code(1)?;
/// let bad_name = SettingsDocumentKind::try_from_name("unknown").expect_err("unknown must fail");
/// let bad_code = SettingsDocumentKind::try_from_wire_code(0).expect_err("0 must fail");
///
/// // Assert
/// assert_eq!(all, [SettingsDocumentKind::Backup, SettingsDocumentKind::Export]);
/// assert!(all[0] < all[1]);
/// assert_eq!(all[0].name(), "backup");
/// assert_eq!(all[0].wire_code(), 1);
/// assert_eq!(all[1].name(), "export");
/// assert_eq!(all[1].wire_code(), 2);
/// assert_eq!(admitted_name, SettingsDocumentKind::Export);
/// assert_eq!(admitted_code, SettingsDocumentKind::Backup);
/// assert_eq!(
///     bad_name.cause(),
///     &SettingsCatalogueErrorCause::DocumentParseFailure {
///         kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
///         setting: None,
///     }
/// );
/// assert_eq!(bad_code.cause(), bad_name.cause());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentKind {
    /// Pre-apply exact restore backup snapshot (`"backup"`, wire code `1`).
    Backup,
    /// Cross-machine portable secret-free settings export (`"export"`, wire code `2`).
    Export,
}

/// Closed top-level JSON field names admitted in `SettingsDocumentVersion::V1` envelopes (`IC-04`, `ST-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentV1Field {
    /// Additive schema version field (`"schema_version"`, wire code `1`).
    SchemaVersion,
    /// Document kind field (`"document_kind"`, wire code `2`).
    DocumentKind,
    /// Non-zero export timestamp in Unix milliseconds (`"exported_at_unix_millis"`, wire code `3`).
    ExportedAtUnixMillis,
    /// Ordered array of `{"key", "value"}` setting entries (`"entries"`, wire code `4`).
    Entries,
}

/// Closed per-entry JSON object field names admitted inside `"entries"` (`IC-04`, `ST-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentEntryField {
    /// Canonical setting identifier key (`"key"`, wire code `1`).
    Key,
    /// Canonical secret-free JSON value (`"value"`, wire code `2`).
    Value,
}

/// Closed pre-parse JSON settings document byte-ceiling presets (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentCeilingPreset {
    /// Minimum admitted document ceiling (`256` B, `"minimum_256b"`, wire code `1`).
    Minimum256B,
    /// Standard interactive control-plane document ceiling (`64 KiB`, `"standard_64kib"`, wire code `2`).
    Standard64KiB,
    /// Maximum admitted document ceiling (`1 MiB`, `"maximum_1mib"`, wire code `3`).
    Maximum1MiB,
}

/// Boundary constructor parameters validated by [`SettingsDocumentByteCeiling::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentByteCeilingConstructorParams {
    /// Candidate pre-parse JSON document byte ceiling (`256..=1_048_576`).
    pub max_bytes: u32,
}

/// Typed infallible constructor parameters for [`SettingsDocumentByteCeiling::from_pre_parse_intake_bounds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentCeilingFromIntakeBoundsParams {
    /// Validated pre-parse intake bounds supplying `settings_document_max_bytes()`.
    pub bounds: PreParseIntakeBoundsConfig,
}

/// Typed infallible constructor parameters for [`SettingsDocumentByteCeiling::from_preset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentCeilingPresetParams {
    /// Closed document byte-ceiling preset.
    pub preset: SettingsDocumentCeilingPreset,
}

/// Validated pre-parse byte ceiling bounded to `MIN_SETTINGS_DOCUMENT_BYTES..=MAX_SETTINGS_DOCUMENT_BYTES` (`XA-01`, `ST-03`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03@v2, XA-01, BRANCH-DOCUMENT-CEILING-BELOW-MINIMUM, BRANCH-DOCUMENT-CEILING-EXCEEDS-MAXIMUM, BRANCH-DOCUMENT-CEILING-VALID
/// // Contract: SettingsDocumentByteCeiling admits ceilings in 256..=1_048_576 via try_new and from_preset while refusing out-of-range ceilings with DeclarationValidation.
/// // Arrange: below-minimum (255), valid preset Standard64KiB (65_536), and over-maximum (1_048_577).
/// // Act: construct via try_new and from_preset.
/// // Assert: Standard64KiB equals try_new(65_536) with max_bytes() == 65_536, while 255 and 1_048_577 fail with BoundBelowMinimum and BoundExceedsMaximum.
/// use settings_catalogue::declaration::{
///     MAX_SETTINGS_DOCUMENT_BYTES, MIN_SETTINGS_DOCUMENT_BYTES, SettingsBoundFieldKind,
///     SettingsDeclarationError,
/// };
/// use settings_catalogue::document_codec::{
///     DocumentCeilingPresetParams, STANDARD_SETTINGS_DOCUMENT_BYTES, SettingsDocumentByteCeiling,
///     SettingsDocumentByteCeilingConstructorParams, SettingsDocumentCeilingPreset,
/// };
/// use settings_catalogue::error::SettingsCatalogueErrorCause;
///
/// // Arrange
/// let preset_ceiling = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
///     preset: SettingsDocumentCeilingPreset::Standard64KiB,
/// });
///
/// // Act
/// let valid = SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
///     max_bytes: STANDARD_SETTINGS_DOCUMENT_BYTES,
/// })?;
/// let too_small =
///     SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
///         max_bytes: MIN_SETTINGS_DOCUMENT_BYTES - 1,
///     })
///     .expect_err("below minimum must fail");
/// let too_large =
///     SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
///         max_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1,
///     })
///     .expect_err("above maximum must fail");
///
/// // Assert
/// assert_eq!(valid, preset_ceiling);
/// assert_eq!(valid.max_bytes(), STANDARD_SETTINGS_DOCUMENT_BYTES);
/// assert_eq!(
///     too_small.cause(),
///     &SettingsCatalogueErrorCause::DeclarationValidation {
///         source: SettingsDeclarationError::BoundBelowMinimum {
///             field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
///             actual: u64::from(MIN_SETTINGS_DOCUMENT_BYTES - 1),
///             min_allowed: u64::from(MIN_SETTINGS_DOCUMENT_BYTES),
///         },
///     }
/// );
/// assert_eq!(
///     too_large.cause(),
///     &SettingsCatalogueErrorCause::DeclarationValidation {
///         source: SettingsDeclarationError::BoundExceedsMaximum {
///             field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
///             actual: u64::from(MAX_SETTINGS_DOCUMENT_BYTES + 1),
///             max_allowed: u64::from(MAX_SETTINGS_DOCUMENT_BYTES),
///         },
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentByteCeiling {
    pub(super) max_bytes: u32,
}

/// Boundary constructor parameters validated by [`SettingsDocumentTimestamp::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentTimestampConstructorParams {
    /// Caller-supplied Unix millisecond timestamp (`>= 1`).
    pub unix_millis: u64,
}

/// Typed infallible constructor parameters for [`SettingsDocumentTimestamp::from_nonzero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSettingsDocumentTimestampParams {
    /// Caller-supplied validated non-zero Unix millisecond timestamp.
    pub unix_millis: NonZeroU64,
}

/// Validated non-zero caller-supplied Unix millisecond document timestamp (`>= MIN_ISSUED_AT_UNIX_MILLIS`, `XA-01`, `ST-03`).
///
/// # Examples
///
/// ```
/// // Covers: ST-03@v2, XA-01, BRANCH-DOCUMENT-TIMESTAMP-ZERO-REFUSED, BRANCH-DOCUMENT-TIMESTAMP-VALID
/// // Contract: SettingsDocumentTimestamp refuses 0_u64 with UnexpectedFieldType and admits non-zero timestamps via try_new and from_nonzero.
/// // Arrange: 0_u64 and NonZeroU64(1_700_000_000_000).
/// // Act: construct via try_new and from_nonzero and inspect unix_millis() / nonzero_unix_millis().
/// // Assert: 0 fails with UnexpectedFieldType; non-zero succeeds and matches from_nonzero.
/// use std::num::NonZeroU64;
/// use settings_catalogue::document_codec::{
///     SettingsDocumentTimestamp, SettingsDocumentTimestampConstructorParams,
///     ValidatedSettingsDocumentTimestampParams,
/// };
/// use settings_catalogue::error::{
///     SettingsCatalogueErrorCause, SettingsDocumentParseFailureKind,
/// };
///
/// // Arrange
/// let nz = NonZeroU64::new(1_700_000_000_000).expect("constant is non-zero");
///
/// // Act
/// let from_try = SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
///     unix_millis: nz.get(),
/// })?;
/// let from_nz = SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
///     unix_millis: nz,
/// });
/// let zero_err = SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
///     unix_millis: 0,
/// })
/// .expect_err("zero timestamp must fail");
///
/// // Assert
/// assert_eq!(from_try, from_nz);
/// assert_eq!(from_try.unix_millis(), 1_700_000_000_000);
/// assert_eq!(from_try.nonzero_unix_millis(), nz);
/// assert_eq!(
///     zero_err.cause(),
///     &SettingsCatalogueErrorCause::DocumentParseFailure {
///         kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
///         setting: None,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentTimestamp {
    pub(super) unix_millis: NonZeroU64,
}

/// Validated metadata header carried by every versioned JSON settings document (`ST-04`, `IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsDocumentMetadata {
    /// Additive schema version (`SettingsDocumentVersion::V1`).
    pub schema_version: SettingsDocumentVersion,
    /// Document kind (`Backup` or `Export`).
    pub document_kind: SettingsDocumentKind,
    /// Caller-supplied non-zero export timestamp in Unix milliseconds.
    pub exported_at_unix_millis: SettingsDocumentTimestamp,
}

/// Boundary constructor parameters validated by [`EncodedSettingsDocument::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedSettingsDocumentConstructorParams {
    /// Additive schema version to encode (`SettingsDocumentVersion::V1`).
    pub schema_version: SettingsDocumentVersion,
    /// Document kind (`Backup` or `Export`).
    pub document_kind: SettingsDocumentKind,
    /// Caller-supplied non-zero export timestamp in Unix milliseconds.
    pub exported_at_unix_millis: SettingsDocumentTimestamp,
    /// Validated maximum encoded JSON byte ceiling.
    pub max_document_bytes: SettingsDocumentByteCeiling,
    /// Control surface initiating backup or export encoding.
    pub surface: SettingsSurfaceIdentifier,
    /// Already-admitted settings snapshot serialized deterministically.
    pub snapshot: AdmittedSettingsSnapshot,
}

/// Secret-free deterministically encoded additive-versioned JSON settings document (`ST-04`, `ST-08`, `IC-04`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedSettingsDocument {
    pub(super) metadata: SettingsDocumentMetadata,
    pub(super) max_document_bytes: SettingsDocumentByteCeiling,
    pub(super) entry_count: usize,
    pub(super) canonical_json: String,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) owned fields extracted from [`AdmittedSettingsDocument::into_parts`].
pub struct AdmittedSettingsDocumentParts {
    /// Validated document envelope metadata.
    pub metadata: SettingsDocumentMetadata,
    /// Full admitted settings snapshot.
    pub snapshot: AdmittedSettingsSnapshot,
    /// Effective validated pairwise-distinct six-store-root set.
    pub effective_store_roots: ValidatedStoreRootSet,
    /// Effective `PCN-CACHE-ONLY-MODE` state after applying the admitted document.
    pub effective_cache_only_mode: bool,
    /// Whether applying the admitted document requires a daemon restart.
    pub requires_daemon_restart: bool,
    /// Whether applying the admitted document requires an `ST-02` store-root migration job.
    pub requires_migration_job: bool,
    /// Unconsumed move-only `XA-02` presence confirmation nonce preserved for downstream custody.
    pub presence_nonce: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) validated and admitted imported settings document (`ST-03`, `ST-04`, `IC-04`, `XA-01`).
pub struct AdmittedSettingsDocument {
    pub(super) metadata: SettingsDocumentMetadata,
    pub(super) snapshot: AdmittedSettingsSnapshot,
    pub(super) effective_store_roots: ValidatedStoreRootSet,
    pub(super) effective_cache_only_mode: bool,
    pub(super) requires_daemon_restart: bool,
    pub(super) requires_migration_job: bool,
    pub(super) presence_nonce: Option<SingleUseWrapper>,
}

/// Four-slot dependency bundle for [`super::import_settings_document`] (`ST-03`, `ST-04`).
#[derive(Clone, Copy, Debug)]
pub struct ImportSettingsDocumentDeps {
    /// Dependencies forwarded to [`Self::admit_settings_mutation`].
    pub admission_deps: SettingsAdmissionDeps,
    /// Injected settings admission function enforcing full snapshot validation and `XA-02` authority.
    pub admit_settings_mutation: AdmitSettingsMutationFn,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) four-slot parameters for [`super::import_settings_document`].
pub struct ImportSettingsDocumentParams {
    /// Validated pre-parse maximum byte ceiling enforced ahead of JSON parsing (`XA-01`).
    pub max_document_bytes: SettingsDocumentByteCeiling,
    /// Optional expected document kind (`Some(Backup)` for restore, `Some(Export)` for cross-machine import, or `None` for either).
    pub expected_kind: Option<SettingsDocumentKind>,
    /// Move-only admission policy context and caller authority carrying any optional unconsumed `XA-02` presence nonce.
    pub admission_params: SettingsAdmissionParams,
}

/// Closed untrusted input payload union accepted by [`super::import_settings_document`] (`XA-01`, `ST-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportSettingsDocumentPayload {
    /// Raw untrusted UTF-8 JSON bytes checked against `max_document_bytes` strictly ahead of `serde_json::from_slice`.
    UntrustedBytes(Vec<u8>),
    /// Untrusted `serde_json::Value` narrowed on entry under bounded depth, node-count, and entry ceilings.
    UntrustedJson(serde_json::Value),
}
