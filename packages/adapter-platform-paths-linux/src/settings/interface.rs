//! Public interface surface for [`super`] defining Linux platform-paths settings constants, closed-set identifiers, validated value types, parameter structs, return aliases, and pre-fold configuration refusals.

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
    StoreRootPathByteLimit,
};

/// Sole admitted configuration document schema version (`XA-01`).
pub const LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION: u16 = 1;

/// Pre-parse raw JSON byte ceiling enforced before `serde_json::from_slice` (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 16_384;

/// Pre-decode JSON nesting ceiling covering root object, sub-objects, and leaf arrays/values (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Pre-decode total JSON value-node ceiling preventing structural amplification (`XA-01`).
pub const MAX_SETTINGS_JSON_NODES: usize = 64;

/// Pre-decode per-object key-count ceiling preventing oversized object maps (`XA-01`).
pub const MAX_SETTINGS_JSON_KEYS_PER_OBJECT: usize = 16;

/// Pre-decode per-string UTF-8 byte ceiling aligned with `MAX_STORE_ROOT_PATH_BYTES` (`XA-01`).
pub const MAX_SETTINGS_JSON_STRING_BYTES: usize = 4_096;

/// Pre-decode array length ceiling covering `retryable_transient_failures` (`XA-01`).
pub const MAX_SETTINGS_JSON_ARRAY_LEN: usize = 8;

/// Declared Linux POSIX `PATH_MAX` path-byte ceiling applied when `max_path_bytes` is omitted (`SI-03`).
pub const DEFAULT_LINUX_MAX_PATH_BYTES: u16 = 4_096;

/// Declared per-call Linux OS discovery deadline in milliseconds applied when `deadline_millis` is omitted.
pub const DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS: u64 = 2_000;

/// Declared bounded non-irreversible retry budget applied when `max_retry_attempts` is omitted.
pub const DEFAULT_LINUX_MAX_RETRY_ATTEMPTS: u8 = 2;

/// Declared base retry backoff in milliseconds applied when `retry_base_backoff_millis` is omitted under nonzero retries.
pub const DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS: u64 = 50;

/// Closed domain identifier typing boundary admission refusals across [`super`] without holding closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxPlatformPathsSettingsDomain {
    /// Domain for [`LinuxPlatformPathsSettingsDomain`] (`settings_domain`).
    SettingsDomain,
    /// Domain for [`LinuxSettingsTopLevelKey`] (`top_level_key`).
    TopLevelKey,
    /// Domain for [`LinuxCallBoundsKey`] (`call_bounds_key`).
    CallBoundsKey,
    /// Domain for [`LinuxOverridePathRejectionReason`] (`override_path_rejection_reason`).
    OverridePathRejectionReason,
}

/// Two-arm boundary admission return type for [`LinuxPlatformPathsSettingsDomain`].
pub type LinuxPlatformPathsSettingsDomainAdmissionReturn =
    Result<LinuxPlatformPathsSettingsDomain, LinuxPlatformPathsSettingsError>;

/// Closed identifier naming every admitted root JSON object key (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-LINUX-SETTINGS-IDENTIFIER-SPELLING, BRANCH-LINUX-SETTINGS-IDENTIFIER-WIRE-CODE, BRANCH-LINUX-SETTINGS-ADMIT-NAME-VALID, BRANCH-LINUX-SETTINGS-ADMIT-WIRE-CODE-VALID
/// // Contract: LinuxSettingsTopLevelKey exposes canonical snake-case names and 1..=4 wire codes with total boundary admission.
/// // Arrange: LinuxSettingsTopLevelKey::StoreRootOverrides alongside boundary literals "store_root_overrides" and 4_u8.
/// // Act: inspect name() and wire_code(), and admit "store_root_overrides" and 4_u8 via try_from_name and try_from_wire_code.
/// // Assert: name() is "store_root_overrides", wire_code() is 4_u8, and both admissions return Ok(LinuxSettingsTopLevelKey::StoreRootOverrides).
/// use adapter_platform_paths_linux::settings::{
///     LinuxPlatformPathsSettingsError, LinuxSettingsTopLevelKey,
/// };
///
/// // Arrange
/// let key = LinuxSettingsTopLevelKey::StoreRootOverrides;
///
/// // Act
/// let spelling = key.name();
/// let code = key.wire_code();
/// let by_name = LinuxSettingsTopLevelKey::try_from_name("store_root_overrides")?;
/// let by_code = LinuxSettingsTopLevelKey::try_from_wire_code(4_u8)?;
///
/// // Assert
/// assert_eq!(spelling, "store_root_overrides");
/// assert_eq!(code, 4_u8);
/// assert_eq!(by_name, LinuxSettingsTopLevelKey::StoreRootOverrides);
/// assert_eq!(by_code, LinuxSettingsTopLevelKey::StoreRootOverrides);
/// Ok::<(), LinuxPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSettingsTopLevelKey {
    /// Required schema version key (`schema_version`).
    SchemaVersion,
    /// Optional path-byte ceiling key (`max_path_bytes`).
    MaxPathBytes,
    /// Optional call-bounds sub-object key (`call_bounds`).
    CallBounds,
    /// Optional `ST-02` store-root overrides sub-object key (`store_root_overrides`).
    StoreRootOverrides,
}

/// Two-arm boundary admission return type for [`LinuxSettingsTopLevelKey`].
pub type LinuxSettingsTopLevelKeyAdmissionReturn =
    Result<LinuxSettingsTopLevelKey, LinuxPlatformPathsSettingsError>;

/// Closed identifier naming every admitted key inside the `call_bounds` JSON object (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxCallBoundsKey {
    /// Per-call OS discovery deadline in milliseconds (`deadline_millis`).
    DeadlineMillis,
    /// Bounded non-irreversible retry attempt ceiling (`max_retry_attempts`).
    MaxRetryAttempts,
    /// Base retry backoff in milliseconds (`retry_base_backoff_millis`).
    RetryBaseBackoffMillis,
    /// Retryable transient failure classes array (`retryable_transient_failures`).
    RetryableTransientFailures,
}

/// Two-arm boundary admission return type for [`LinuxCallBoundsKey`].
pub type LinuxCallBoundsKeyAdmissionReturn =
    Result<LinuxCallBoundsKey, LinuxPlatformPathsSettingsError>;

/// Closed rejection reason classifying Linux POSIX override-path syntax and bound refusals without echoing untrusted path text (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxOverridePathRejectionReason {
    /// Candidate path string was empty (`empty_path`).
    EmptyPath,
    /// Candidate path did not start with `/` (`not_posix_absolute`).
    NotPosixAbsolute,
    /// Candidate path contained an interior NUL byte (`contains_nul_byte`).
    ContainsNulByte,
    /// Candidate path contained an ASCII control byte `< 0x20` or `0x7F` (`contains_control_character`).
    ContainsControlCharacter,
    /// Candidate path ended with `/` or contained `//`, `.`, or `..` segments (`contains_non_canonical_segment`).
    ContainsNonCanonicalSegment,
    /// Candidate path was the filesystem root `/` (`root_directory_forbidden`).
    RootDirectoryForbidden,
    /// Candidate path UTF-8 byte length exceeded the admitted `StoreRootPathByteLimit` (`exceeds_path_byte_limit`).
    ExceedsPathByteLimit,
}

/// Two-arm boundary admission return type for [`LinuxOverridePathRejectionReason`].
pub type LinuxOverridePathRejectionReasonAdmissionReturn =
    Result<LinuxOverridePathRejectionReason, LinuxPlatformPathsSettingsError>;

/// Boundary constructor parameters for [`LinuxStoreRootOverridePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxStoreRootOverridePathConstructorParams {
    /// `ST-02` store root whose override path is being admitted.
    pub store_root: StoreRootKind,
    /// Raw candidate canonical POSIX absolute path string.
    pub raw_path: String,
    /// Validated path-byte ceiling enforced on `raw_path`.
    pub path_byte_limit: StoreRootPathByteLimit,
}

/// Validated canonical non-root Linux POSIX absolute override path bounded within `StoreRootPathByteLimit` (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-VALID
/// // Contract: LinuxStoreRootOverridePath::try_new admits a canonical non-root POSIX absolute path within the byte ceiling and exposes as_str and byte_len infallibly.
/// // Arrange: StoreRootKind::Config, canonical path "/var/lib/chaintorrent/config", and a 256-byte StoreRootPathByteLimit.
/// // Act: construct LinuxStoreRootOverridePath via try_new and query as_str() and byte_len().
/// // Assert: as_str() equals "/var/lib/chaintorrent/config" and byte_len() equals 28.
/// use adapter_platform_paths_linux::settings::{
///     LinuxPlatformPathsSettingsError, LinuxStoreRootOverridePath,
///     LinuxStoreRootOverridePathConstructorParams,
/// };
/// use platform_paths_port::declaration::{
///     StoreRootKind, StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParams,
/// };
///
/// // Arrange
/// let limit = StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
///     max_path_bytes: 256,
/// })
/// .map_err(LinuxPlatformPathsSettingsError::InvalidPathByteLimit)?;
/// let raw = "/var/lib/chaintorrent/config".to_owned();
///
/// // Act
/// let override_path = LinuxStoreRootOverridePath::try_new(
///     LinuxStoreRootOverridePathConstructorParams {
///         store_root: StoreRootKind::Config,
///         raw_path: raw,
///         path_byte_limit: limit,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(override_path.as_str(), "/var/lib/chaintorrent/config");
/// assert_eq!(override_path.byte_len(), 28);
/// Ok::<(), LinuxPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxStoreRootOverridePath {
    /// Private validated canonical non-root POSIX absolute path.
    pub(super) canonical_posix_path: String,
}

/// Two-arm validation return type for [`LinuxStoreRootOverridePath::try_new`].
pub type LinuxStoreRootOverridePathReturn =
    Result<LinuxStoreRootOverridePath, LinuxPlatformPathsSettingsError>;

/// Pre-validated constructor parameters for [`LinuxPlatformPathsSettings::from_validated_no_overrides`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedLinuxPlatformPathsSettingsNoOverridesParams {
    /// Previously validated store-root path-byte ceiling.
    pub path_byte_limit: StoreRootPathByteLimit,
    /// Previously validated operational adapter call bounds.
    pub call_bounds: PlatformPathsCallBounds,
}

/// Boundary constructor parameters for [`LinuxPlatformPathsSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsSettingsConstructorParams {
    /// Configuration schema version (must equal [`LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Raw requested path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_path_bytes: u16,
    /// Raw requested call bounds validated through [`PlatformPathsCallBounds::try_new`].
    pub call_bounds: PlatformPathsCallBoundsConstructorParams,
    /// Raw candidate `ST-02` store-root override paths.
    pub store_root_overrides: BTreeMap<StoreRootKind, String>,
}

/// Validated Linux platform-paths settings carrying holder-scoped call bounds, POSIX path-byte ceiling, and pairwise distinct non-overlapping `ST-02` store-root overrides (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-VALID-DEFAULTS, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// // Contract: admit_linux_platform_paths_settings_bytes admits a versioned minimal JSON document and applies declared Linux operational defaults with zero store-root overrides.
/// // Arrange: raw JSON bytes "{\"schema_version\":1}".
/// // Act: call admit_linux_platform_paths_settings_bytes.
/// // Assert: schema_version is 1, max_path_bytes is DEFAULT_LINUX_MAX_PATH_BYTES, call_bounds match Linux defaults, and store_root_overrides is empty.
/// use adapter_platform_paths_linux::settings::{
///     AdmitLinuxPlatformPathsSettingsBytesDeps, AdmitLinuxPlatformPathsSettingsBytesParams,
///     DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS, DEFAULT_LINUX_MAX_PATH_BYTES,
///     DEFAULT_LINUX_MAX_RETRY_ATTEMPTS, DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
///     LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, LinuxPlatformPathsSettingsError,
///     admit_linux_platform_paths_settings_bytes,
/// };
/// use platform_paths_port::declaration::StoreRootKind;
///
/// // Arrange
/// let deps = AdmitLinuxPlatformPathsSettingsBytesDeps {};
/// let params = AdmitLinuxPlatformPathsSettingsBytesParams {};
/// let raw = br#"{"schema_version":1}"#;
///
/// // Act
/// let settings = admit_linux_platform_paths_settings_bytes(&deps, params, raw)?;
///
/// // Assert
/// assert_eq!(
///     settings.schema_version(),
///     LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
/// );
/// assert_eq!(settings.max_path_bytes(), DEFAULT_LINUX_MAX_PATH_BYTES);
/// assert_eq!(
///     settings.call_bounds().deadline_millis(),
///     DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS
/// );
/// assert_eq!(
///     settings.call_bounds().max_retry_attempts(),
///     DEFAULT_LINUX_MAX_RETRY_ATTEMPTS
/// );
/// assert_eq!(
///     settings.call_bounds().retry_base_backoff_millis(),
///     DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS
/// );
/// assert!(settings.store_root_overrides().is_empty());
/// assert_eq!(settings.override_for(StoreRootKind::Config), None);
/// Ok::<(), LinuxPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsSettings {
    /// Admitted schema version.
    pub(super) schema_version: u16,
    /// Admitted store-root path-byte ceiling.
    pub(super) path_byte_limit: StoreRootPathByteLimit,
    /// Admitted operational adapter call bounds.
    pub(super) call_bounds: PlatformPathsCallBounds,
    /// Validated pairwise distinct non-overlapping `ST-02` store-root overrides.
    pub(super) store_root_overrides: BTreeMap<StoreRootKind, LinuxStoreRootOverridePath>,
}

/// Two-arm validation return type for [`LinuxPlatformPathsSettings::try_new`], [`super::admit_linux_platform_paths_settings`], and [`super::admit_linux_platform_paths_settings_bytes`].
pub type LinuxPlatformPathsSettingsReturn =
    Result<LinuxPlatformPathsSettings, LinuxPlatformPathsSettingsError>;

/// Dependency slot for [`super::admit_linux_platform_paths_settings`] (fieldless; pure pre-fold admission calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsDeps {}

/// Parameter slot for [`super::admit_linux_platform_paths_settings`] (fieldless; all Linux bounds and defaults are declared constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsParams {}

/// Four-slot validating standalone function signature for [`super::admit_linux_platform_paths_settings`].
pub type AdmitLinuxPlatformPathsSettingsFn = fn(
    &AdmitLinuxPlatformPathsSettingsDeps,
    AdmitLinuxPlatformPathsSettingsParams,
    serde_json::Value,
) -> LinuxPlatformPathsSettingsReturn;

/// Dependency slot for [`super::admit_linux_platform_paths_settings_bytes`] (fieldless; pure pre-fold admission calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsBytesDeps {}

/// Parameter slot for [`super::admit_linux_platform_paths_settings_bytes`] (fieldless; raw byte ceiling is [`MAX_SETTINGS_JSON_BYTES`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsBytesParams {}

/// Four-slot validating standalone function signature for [`super::admit_linux_platform_paths_settings_bytes`].
pub type AdmitLinuxPlatformPathsSettingsBytesFn = fn(
    &AdmitLinuxPlatformPathsSettingsBytesDeps,
    AdmitLinuxPlatformPathsSettingsBytesParams,
    &[u8],
) -> LinuxPlatformPathsSettingsReturn;

/// Secret-free, uniquely owned pre-fold configuration refusal for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxPlatformPathsSettingsError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose spelling admission refused the text.
        domain: LinuxPlatformPathsSettingsDomain,
    },
    /// Boundary wire code (`0_u8` or out-of-range) matched no member in `domain`.
    UnknownWireCode {
        /// Identifier domain whose wire-code admission refused the byte.
        domain: LinuxPlatformPathsSettingsDomain,
        /// Rejected raw wire-code byte.
        wire_code: u8,
    },
    /// Raw JSON byte payload exceeded [`MAX_SETTINGS_JSON_BYTES`].
    JsonDocumentBytesExceedLimit {
        /// Actual byte length of the rejected payload.
        actual_bytes: usize,
        /// Maximum permitted byte length (`MAX_SETTINGS_JSON_BYTES`).
        max_allowed: usize,
    },
    /// Parsed JSON nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDocumentDepthExceedsLimit {
        /// Maximum permitted nesting depth (`MAX_SETTINGS_JSON_DEPTH`).
        max_allowed: usize,
    },
    /// Parsed JSON value-node count exceeded [`MAX_SETTINGS_JSON_NODES`].
    JsonDocumentNodesExceedLimit {
        /// Maximum permitted value-node count (`MAX_SETTINGS_JSON_NODES`).
        max_allowed: usize,
    },
    /// Parsed JSON object key count exceeded [`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`].
    JsonObjectKeysExceedLimit {
        /// Actual key count of the rejected object.
        actual_keys: usize,
        /// Maximum permitted key count (`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`).
        max_allowed: usize,
    },
    /// Parsed JSON string byte length exceeded [`MAX_SETTINGS_JSON_STRING_BYTES`].
    JsonStringBytesExceedLimit {
        /// Actual UTF-8 byte length of the rejected string.
        actual_bytes: usize,
        /// Maximum permitted string byte length (`MAX_SETTINGS_JSON_STRING_BYTES`).
        max_allowed: usize,
    },
    /// Parsed JSON array length exceeded [`MAX_SETTINGS_JSON_ARRAY_LEN`].
    JsonArrayLengthExceedsLimit {
        /// Actual element count of the rejected array.
        actual_len: usize,
        /// Maximum permitted array length (`MAX_SETTINGS_JSON_ARRAY_LEN`).
        max_allowed: usize,
    },
    /// Raw bytes were invalid UTF-8 or malformed JSON syntax.
    InvalidJsonSyntax,
    /// Top-level JSON value was not a JSON object.
    RootDocumentMustBeObject,
    /// Root JSON object contained an unrecognized key.
    UnknownTopLevelKey,
    /// Root JSON object omitted required `schema_version`.
    MissingSchemaVersion,
    /// Admitted `schema_version` did not match [`LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Rejected schema version number.
        schema_version: u16,
        /// Sole supported schema version (`LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`).
        supported_version: u16,
    },
    /// Top-level JSON field had an invalid JSON value type or out-of-range integer width.
    InvalidFieldType {
        /// Typed top-level key whose value had an invalid type.
        key: LinuxSettingsTopLevelKey,
    },
    /// `call_bounds` JSON object contained an unrecognized key.
    UnknownCallBoundsKey,
    /// Field inside `call_bounds` had an invalid JSON value type or out-of-range integer width.
    InvalidCallBoundsFieldType {
        /// Typed `call_bounds` key whose value had an invalid type.
        key: LinuxCallBoundsKey,
    },
    /// Element of `retryable_transient_failures` matched no [`PlatformPathsTransientFailureClass`] spelling.
    UnknownTransientFailureClassName,
    /// Element of `retryable_transient_failures` repeated a previously listed [`PlatformPathsTransientFailureClass`].
    DuplicateTransientFailureClass {
        /// Duplicated transient failure class.
        failure_class: PlatformPathsTransientFailureClass,
    },
    /// `store_root_overrides` JSON object contained an unrecognized store-root key.
    UnknownStoreRootKey,
    /// Entry in `store_root_overrides` mapped a valid [`StoreRootKind`] to a non-string JSON value.
    InvalidStoreRootOverrideValueType {
        /// Store root whose override value was not a JSON string.
        store_root: StoreRootKind,
    },
    /// Path-byte ceiling failed [`StoreRootPathByteLimit::try_new`].
    InvalidPathByteLimit(PlatformPathsDeclarationError),
    /// Call bounds failed [`PlatformPathsCallBounds::try_new`].
    InvalidCallBounds(PlatformPathsDeclarationError),
    /// Candidate override path for `store_root` violated Linux POSIX canonical path rules or byte ceiling.
    InvalidStoreRootOverridePath {
        /// Store root whose override path was refused.
        store_root: StoreRootKind,
        /// Typed syntax or bound rejection reason.
        reason: LinuxOverridePathRejectionReason,
    },
    /// Two distinct `ST-02` store roots resolved to the same canonical POSIX path.
    CoincidingStoreRootOverrides {
        /// Lower canonical [`StoreRootKind`] in `Ord` order.
        first_root: StoreRootKind,
        /// Higher canonical [`StoreRootKind`] in `Ord` order.
        second_root: StoreRootKind,
    },
    /// One `ST-02` store root's canonical POSIX path was a strict directory ancestor of another's.
    OverlappingStoreRootOverrides {
        /// Store root whose path is the strict directory ancestor.
        ancestor_root: StoreRootKind,
        /// Store root whose path is nested inside `ancestor_root`.
        descendant_root: StoreRootKind,
    },
}
