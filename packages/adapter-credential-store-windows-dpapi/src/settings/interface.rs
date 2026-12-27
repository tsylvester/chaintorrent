//! Constants, closed-set identifiers, validated settings record, four-slot admission types, and pre-fold refusal error for [`super`].

use credential_store_port::declaration::CredentialStoreIdentifier;

/// Fixed adapter member identifier for the Windows DPAPI credential-store adapter.
pub const ADAPTER_IDENTIFIER: CredentialStoreIdentifier = CredentialStoreIdentifier::WindowsDpapi;

/// Admitted settings-document schema version for Windows DPAPI settings.
pub const WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION: u32 = 1;

/// Fixed headless daemon `CRYPTPROTECT_UI_FORBIDDEN` posture suppressing interactive OS prompts.
pub const WINDOWS_DPAPI_PROMPT_SUPPRESSED: bool = true;

/// Fixed user-scoped DPAPI protection excluding `CRYPTPROTECT_LOCAL_MACHINE` (`IW-04`).
pub const WINDOWS_DPAPI_CURRENT_USER_ONLY: bool = true;

/// Fixed mandatory zeroization of unprotected DPAPI wrapping-key buffers on drop (`CR-07`).
pub const WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP: bool = true;

/// Fixed prohibition against persisting decrypted credentials or piece-group keys in DPAPI storage (`IW-04`, `CR-07`).
pub const WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE: bool = false;

/// Maximum raw UTF-8 JSON byte length admitted prior to parsing and maximum encoded byte budget on `serde_json::Value` entry (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 4_096;

/// Maximum JSON container nesting depth admitted on untrusted settings documents (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Maximum total JSON value nodes traversed across an untrusted settings document (`XA-01`).
pub const MAX_SETTINGS_JSON_NODES: usize = 64;

/// Maximum fuzz input byte length (strictly greater than [`MAX_SETTINGS_JSON_BYTES`] so oversized pre-parse refusals are fuzzed).
pub const MAX_FUZZ_INPUT_BYTES: usize = 8_192;

/// Maximum fuzz execution iterations per bounded fuzz run.
pub const MAX_FUZZ_RUNS: u64 = 100_000;

/// Maximum fuzz execution wall-clock duration in seconds per bounded fuzz run.
pub const MAX_FUZZ_DURATION_SECS: u64 = 60;

/// Fail-closed default visible-ASCII keystore namespace prefix.
pub const DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.windows_dpapi.wrapping_keys";

/// Fail-closed default DPAPI optional-entropy scope.
pub const DEFAULT_ENTROPY_SCOPE: DpapiEntropyScope = DpapiEntropyScope::HolderNamespaceAndSlot;

/// Minimum byte length for non-secret DPAPI `pOptionalEntropy` domain-separation labels.
pub const MIN_DPAPI_ENTROPY_LABEL_BYTES: usize = 1;

/// Maximum byte length for non-secret DPAPI `pOptionalEntropy` domain-separation labels.
pub const MAX_DPAPI_ENTROPY_LABEL_BYTES: usize = 128;

/// Fail-closed default non-secret DPAPI `pOptionalEntropy` domain-separation label.
pub const DEFAULT_ENTROPY_LABEL: &str = "chaintorrent.dpapi.entropy.v1";

/// Fail-closed single-holder least-authority default principal allowlist ceiling (`IW-04`).
pub const DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = 1;

/// Minimum per-call DPAPI operation timeout in milliseconds.
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Maximum per-call DPAPI operation timeout in milliseconds.
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Fail-closed default per-call DPAPI operation timeout in milliseconds.
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Minimum retry attempt count for transient DPAPI contention.
pub const MIN_RETRY_ATTEMPTS: u8 = 0;

/// Maximum retry attempt count for transient DPAPI contention.
pub const MAX_RETRY_ATTEMPTS: u8 = 5;

/// Fail-closed default retry attempt count for transient DPAPI contention.
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 2;

/// Minimum base exponential backoff delay in milliseconds.
pub const MIN_RETRY_BASE_BACKOFF_MILLIS: u64 = 10;

/// Maximum base exponential backoff delay in milliseconds.
pub const MAX_RETRY_BASE_BACKOFF_MILLIS: u64 = 2_000;

/// Fail-closed default base exponential backoff delay in milliseconds.
pub const DEFAULT_RETRY_BASE_BACKOFF_MILLIS: u64 = 50;

/// Minimum ceiling for exponential retry backoff delay in milliseconds.
pub const MIN_RETRY_MAX_BACKOFF_MILLIS: u64 = 50;

/// Maximum ceiling for exponential retry backoff delay in milliseconds.
pub const MAX_RETRY_MAX_BACKOFF_MILLIS: u64 = 10_000;

/// Fail-closed default ceiling for exponential retry backoff delay in milliseconds.
pub const DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 500;

/// Two-arm return type for [`DpapiEntropyScope::try_from_name`] and [`DpapiEntropyScope::try_from_wire_code`].
pub type DpapiEntropyScopeAdmissionReturn = Result<DpapiEntropyScope, WindowsDpapiSettingsError>;

/// Closed DPAPI `pOptionalEntropy` binding scope ensuring blobs are always bound to holder namespace and slot (`IW-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, BRANCH-ENTROPY-SCOPE-TRY-FROM-NAME-VALID, BRANCH-ENTROPY-SCOPE-TRY-FROM-WIRE-CODE-VALID
/// // Contract: DpapiEntropyScope round-trips canonical spellings and nonzero wire codes.
/// // Arrange: canonical spelling and wire code for HolderNamespaceAndSlot.
/// // Act: call DpapiEntropyScope::try_from_name and DpapiEntropyScope::try_from_wire_code.
/// // Assert: both calls return Ok(DpapiEntropyScope::HolderNamespaceAndSlot).
/// use adapter_credential_store_windows_dpapi::settings::{
///     DpapiEntropyScope, WindowsDpapiSettingsError,
/// };
///
/// // Arrange
/// let expected = DpapiEntropyScope::HolderNamespaceAndSlot;
///
/// // Act
/// let by_name = DpapiEntropyScope::try_from_name(expected.name())?;
/// let by_code = DpapiEntropyScope::try_from_wire_code(expected.wire_code())?;
///
/// // Assert
/// assert_eq!(by_name, expected);
/// assert_eq!(by_code, expected);
/// Ok::<(), WindowsDpapiSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DpapiEntropyScope {
    /// Binds DPAPI optional entropy to the holder namespace and wrapping-key slot identifier.
    HolderNamespaceAndSlot,
    /// Binds DPAPI optional entropy to the holder namespace, wrapping-key slot identifier, and principal profile.
    HolderNamespaceSlotAndPrincipalProfile,
}

/// Two-arm return type for [`WindowsDpapiSettingsField::try_from_name`] and [`WindowsDpapiSettingsField::try_from_wire_code`].
pub type WindowsDpapiSettingsFieldAdmissionReturn =
    Result<WindowsDpapiSettingsField, WindowsDpapiSettingsError>;

/// Closed set of recognized JSON configuration field names for [`WindowsDpapiSettings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsDpapiSettingsField {
    /// Settings document schema version (`"schema_version"`).
    SchemaVersion,
    /// Holder-scoped keystore namespace prefix (`"keystore_namespace"`).
    KeystoreNamespace,
    /// DPAPI optional-entropy scope (`"entropy_scope"`).
    EntropyScope,
    /// Non-secret DPAPI optional-entropy domain-separation label (`"entropy_label"`).
    EntropyLabel,
    /// Maximum authorized holder principals (`"max_authorized_principals"`).
    MaxAuthorizedPrincipals,
    /// Per-call DPAPI deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Maximum transient retry attempts (`"max_retry_attempts"`).
    MaxRetryAttempts,
    /// Base exponential retry backoff in milliseconds (`"retry_base_backoff_millis"`).
    RetryBaseBackoffMillis,
    /// Maximum exponential retry backoff ceiling in milliseconds (`"retry_max_backoff_millis"`).
    RetryMaxBackoffMillis,
}

/// Validated Windows DPAPI adapter configuration record admitted prior to composition-root fold.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, CR-07, BRANCH-SETTINGS-FAIL-CLOSED-DEFAULTS
/// // Contract: WindowsDpapiSettings::fail_closed_defaults returns a valid single-holder fail-closed configuration bound to WindowsDpapi.
/// // Arrange: no input arguments.
/// // Act: construct WindowsDpapiSettings::fail_closed_defaults().
/// // Assert: adapter_identifier is WindowsDpapi and all fields equal their declared fail-closed defaults.
/// use adapter_credential_store_windows_dpapi::settings::{
///     ADAPTER_IDENTIFIER, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENTROPY_LABEL,
///     DEFAULT_ENTROPY_SCOPE, DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
///     DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
///     DEFAULT_RETRY_MAX_BACKOFF_MILLIS, WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
///     WindowsDpapiSettings,
/// };
///
/// // Arrange
/// // (fail_closed_defaults takes no input)
///
/// // Act
/// let settings = WindowsDpapiSettings::fail_closed_defaults();
///
/// // Assert
/// assert_eq!(settings.adapter_identifier(), ADAPTER_IDENTIFIER);
/// assert_eq!(settings.schema_version(), WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION);
/// assert_eq!(settings.keystore_namespace(), DEFAULT_KEYSTORE_NAMESPACE);
/// assert_eq!(settings.entropy_scope(), DEFAULT_ENTROPY_SCOPE);
/// assert_eq!(settings.entropy_label(), DEFAULT_ENTROPY_LABEL);
/// assert_eq!(settings.max_authorized_principals(), DEFAULT_MAX_AUTHORIZED_PRINCIPALS);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// assert_eq!(settings.retry_base_backoff_millis(), DEFAULT_RETRY_BASE_BACKOFF_MILLIS);
/// assert_eq!(settings.retry_max_backoff_millis(), DEFAULT_RETRY_MAX_BACKOFF_MILLIS);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsDpapiSettings {
    pub(super) schema_version: u32,
    pub(super) keystore_namespace: String,
    pub(super) entropy_scope: DpapiEntropyScope,
    pub(super) entropy_label: String,
    pub(super) max_authorized_principals: usize,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_base_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
}

/// Fieldless collaborator slot for Windows DPAPI settings admission (invokes no external port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsDpapiSettingsDeps {}

/// Fieldless parameter slot for Windows DPAPI settings admission (all bounds and defaults are declared constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsDpapiSettingsParams {}

/// Success arm type for Windows DPAPI settings admission.
pub type AdmitWindowsDpapiSettingsSuccessReturn = WindowsDpapiSettings;

/// Error arm type for Windows DPAPI settings admission.
pub type AdmitWindowsDpapiSettingsErrorReturn = WindowsDpapiSettingsError;

/// Two-arm return type for [`super::admit_windows_dpapi_settings`] and [`super::admit_windows_dpapi_settings_bytes`].
pub type AdmitWindowsDpapiSettingsReturn =
    Result<AdmitWindowsDpapiSettingsSuccessReturn, AdmitWindowsDpapiSettingsErrorReturn>;

/// Standalone function-pointer alias for [`super::admit_windows_dpapi_settings`].
pub type AdmitWindowsDpapiSettingsFn = fn(
    &AdmitWindowsDpapiSettingsDeps,
    AdmitWindowsDpapiSettingsParams,
    serde_json::Value,
) -> AdmitWindowsDpapiSettingsReturn;

/// Standalone function-pointer alias for [`super::admit_windows_dpapi_settings_bytes`].
pub type AdmitWindowsDpapiSettingsBytesFn = fn(
    &AdmitWindowsDpapiSettingsDeps,
    AdmitWindowsDpapiSettingsParams,
    &[u8],
) -> AdmitWindowsDpapiSettingsReturn;

/// Distinct secret-free pre-fold configuration refusal for Windows DPAPI settings admission (`XA-01`, `IW-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsDpapiSettingsError {
    /// Raw or serialized settings JSON byte length exceeded [`MAX_SETTINGS_JSON_BYTES`].
    InputBytesExceedMaximum {
        /// Observed UTF-8 JSON byte length.
        actual_byte_length: usize,
        /// Declared maximum byte length ceiling.
        max_byte_length: usize,
    },
    /// Raw settings bytes were invalid UTF-8, syntactically invalid JSON, or carried trailing non-whitespace bytes.
    MalformedJsonDocument,
    /// Top-level JSON object repeated a recognized [`WindowsDpapiSettingsField`] key.
    DuplicateSettingsField {
        /// Recognized field that appeared more than once.
        field: WindowsDpapiSettingsField,
    },
    /// JSON container nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsMaximum {
        /// Declared maximum container nesting depth.
        max_depth: usize,
    },
    /// Total JSON value nodes exceeded [`MAX_SETTINGS_JSON_NODES`].
    JsonNodeCountExceedsMaximum {
        /// Declared maximum JSON node count.
        max_nodes: usize,
    },
    /// Settings document root was not a JSON object.
    NonObjectSettingsDocument,
    /// Top-level JSON object contained an unrecognized configuration key (raw key text intentionally omitted under `CR-07`).
    UnknownSettingsField,
    /// Entropy-scope string matched no canonical [`DpapiEntropyScope`] spelling (raw text intentionally omitted under `CR-07`).
    UnknownEntropyScopeName,
    /// Entropy-scope wire code matched no canonical [`DpapiEntropyScope`] discriminant.
    UnknownEntropyScopeWireCode {
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Settings-field string matched no canonical [`WindowsDpapiSettingsField`] spelling (raw text intentionally omitted under `CR-07`).
    UnknownSettingsFieldName,
    /// Settings-field wire code matched no canonical [`WindowsDpapiSettingsField`] discriminant.
    UnknownSettingsFieldWireCode {
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Recognized settings field held a JSON value whose type or integer range did not match its declared Rust type.
    InvalidFieldType {
        /// Recognized field whose JSON value had an incompatible type or integer range.
        field: WindowsDpapiSettingsField,
    },
    /// `schema_version` held a `u32` unequal to [`WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Observed schema version value.
        actual: u32,
        /// Expected admitted schema version.
        expected: u32,
    },
    /// `keystore_namespace` or `entropy_label` was an empty string.
    EmptyLabel {
        /// Label field that was empty.
        field: WindowsDpapiSettingsField,
    },
    /// `keystore_namespace` or `entropy_label` exceeded its maximum byte length.
    LabelExceedsMaximum {
        /// Label field that exceeded its maximum length.
        field: WindowsDpapiSettingsField,
        /// Observed label byte length.
        actual_byte_length: usize,
        /// Declared maximum label byte length.
        max_byte_length: usize,
    },
    /// `keystore_namespace` or `entropy_label` contained a byte outside visible ASCII `0x21..=0x7E`.
    InvalidLabelByte {
        /// Label field containing the invalid byte.
        field: WindowsDpapiSettingsField,
        /// Earliest zero-based byte offset of the offending byte.
        byte_offset: usize,
        /// Offending byte value outside `0x21..=0x7E`.
        offending_byte: u8,
    },
    /// `max_authorized_principals` fell outside `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS`.
    PrincipalLimitOutOfBounds {
        /// Observed principal allowlist ceiling.
        actual: usize,
        /// Minimum admitted principal ceiling.
        min: usize,
        /// Maximum admitted principal ceiling.
        max: usize,
    },
    /// `call_deadline_millis` fell outside [`MIN_CALL_DEADLINE_MILLIS`]..=[`MAX_CALL_DEADLINE_MILLIS`].
    CallDeadlineOutOfBounds {
        /// Observed call deadline in milliseconds.
        actual_millis: u64,
        /// Minimum admitted call deadline in milliseconds.
        min_millis: u64,
        /// Maximum admitted call deadline in milliseconds.
        max_millis: u64,
    },
    /// `max_retry_attempts` fell outside [`MIN_RETRY_ATTEMPTS`]..=[`MAX_RETRY_ATTEMPTS`].
    RetryAttemptsOutOfBounds {
        /// Observed retry attempt count.
        actual: u8,
        /// Minimum admitted retry attempt count.
        min: u8,
        /// Maximum admitted retry attempt count.
        max: u8,
    },
    /// `retry_base_backoff_millis` fell outside [`MIN_RETRY_BASE_BACKOFF_MILLIS`]..=[`MAX_RETRY_BASE_BACKOFF_MILLIS`].
    RetryBaseBackoffOutOfBounds {
        /// Observed base retry backoff in milliseconds.
        actual_millis: u64,
        /// Minimum admitted base retry backoff in milliseconds.
        min_millis: u64,
        /// Maximum admitted base retry backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` fell outside [`MIN_RETRY_MAX_BACKOFF_MILLIS`]..=[`MAX_RETRY_MAX_BACKOFF_MILLIS`].
    RetryMaxBackoffOutOfBounds {
        /// Observed maximum retry backoff in milliseconds.
        actual_millis: u64,
        /// Minimum admitted maximum retry backoff in milliseconds.
        min_millis: u64,
        /// Maximum admitted maximum retry backoff in milliseconds.
        max_millis: u64,
    },
    /// Resolved `retry_base_backoff_millis` exceeded resolved `retry_max_backoff_millis`.
    RetryBaseExceedsMaxBackoff {
        /// Resolved base retry backoff in milliseconds.
        base_millis: u64,
        /// Resolved maximum retry backoff in milliseconds.
        max_millis: u64,
    },
    /// Resolved `retry_max_backoff_millis` exceeded resolved `call_deadline_millis`.
    RetryMaxBackoffExceedsCallDeadline {
        /// Resolved maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
        /// Resolved per-call DPAPI deadline in milliseconds.
        call_deadline_millis: u64,
    },
}
