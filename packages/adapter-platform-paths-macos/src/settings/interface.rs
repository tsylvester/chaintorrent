//! Public interface surface for [`super`] defining schema/structural constants, closed-set identifiers, validated macOS override-path and settings value types, parameter structs, return aliases, and secret-free configuration refusal error.

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
    StoreRootPathByteLimit,
};

/// Sole admitted macOS platform-paths settings JSON document schema version (`XA-01`).
pub const MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION: u16 = 1;

/// Pre-parse raw JSON byte ceiling enforced prior to `serde_json::from_slice` (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 16_384;

/// Pre-decode JSON nesting depth ceiling covering root object, sub-objects, and leaf arrays/values (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Pre-decode total JSON value-node ceiling preventing structural amplification across sibling trees (`XA-01`).
pub const MAX_SETTINGS_JSON_NODES: usize = 64;

/// Pre-decode per-object key-count ceiling preventing oversized JSON object maps (`XA-01`).
pub const MAX_SETTINGS_JSON_KEYS_PER_OBJECT: usize = 16;

/// Pre-decode per-string UTF-8 byte ceiling aligned with `MAX_STORE_ROOT_PATH_BYTES` (`XA-01`).
pub const MAX_SETTINGS_JSON_STRING_BYTES: usize = 4_096;

/// Pre-decode JSON array length ceiling covering `retryable_transient_failures` (`XA-01`).
pub const MAX_SETTINGS_JSON_ARRAY_LEN: usize = 8;

/// Declared macOS POSIX `PATH_MAX` path-byte ceiling (`1_024` bytes) applied when `max_path_bytes` is omitted (`SI-03`).
pub const DEFAULT_MACOS_MAX_PATH_BYTES: u16 = 1_024;

/// Declared per-call macOS OS discovery deadline in milliseconds (`2_000` ms) applied when omitted (`XA-01`).
pub const DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS: u64 = 2_000;

/// Declared bounded non-irreversible retry budget (`2` attempts) applied when omitted (`XA-01`).
pub const DEFAULT_MACOS_MAX_RETRY_ATTEMPTS: u8 = 2;

/// Declared base retry backoff in milliseconds (`50` ms) applied when retries are enabled and omitted (`XA-01`).
pub const DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS: u64 = 50;

/// Closed domain identifier typing closed-set admission refusals across [`super`] without holding closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosPlatformPathsSettingsDomain {
    /// Domain for [`MacosPlatformPathsSettingsDomain`].
    SettingsDomain,
    /// Domain for [`MacosSettingsTopLevelKey`].
    TopLevelKey,
    /// Domain for [`MacosCallBoundsKey`].
    CallBoundsKey,
    /// Domain for [`MacosOverridePathRejectionReason`].
    OverridePathRejectionReason,
}

/// Two-arm boundary admission return type for [`MacosPlatformPathsSettingsDomain`].
pub type MacosPlatformPathsSettingsDomainAdmissionReturn =
    Result<MacosPlatformPathsSettingsDomain, MacosPlatformPathsSettingsError>;

/// Closed identifier naming every admitted root JSON object key in a macOS settings document (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosSettingsTopLevelKey {
    /// Required document schema version key (`schema_version`).
    SchemaVersion,
    /// Optional path-byte ceiling key (`max_path_bytes`).
    MaxPathBytes,
    /// Optional adapter call-bounds object key (`call_bounds`).
    CallBounds,
    /// Optional `ST-02` store-root overrides object key (`store_root_overrides`).
    StoreRootOverrides,
}

/// Two-arm boundary admission return type for [`MacosSettingsTopLevelKey`].
pub type MacosSettingsTopLevelKeyAdmissionReturn =
    Result<MacosSettingsTopLevelKey, MacosPlatformPathsSettingsError>;

/// Closed identifier naming every admitted key inside the `call_bounds` JSON object (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosCallBoundsKey {
    /// Per-call OS discovery deadline in milliseconds (`deadline_millis`).
    DeadlineMillis,
    /// Bounded non-irreversible retry attempt ceiling (`max_retry_attempts`).
    MaxRetryAttempts,
    /// Base retry backoff in milliseconds (`retry_base_backoff_millis`).
    RetryBaseBackoffMillis,
    /// Array of retryable transient failure class names (`retryable_transient_failures`).
    RetryableTransientFailures,
}

/// Two-arm boundary admission return type for [`MacosCallBoundsKey`].
pub type MacosCallBoundsKeyAdmissionReturn =
    Result<MacosCallBoundsKey, MacosPlatformPathsSettingsError>;

/// Closed classification of macOS POSIX override-path syntax and bound refusals without echoing untrusted path text (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosOverridePathRejectionReason {
    /// Override path string was empty (`empty_path`).
    EmptyPath,
    /// Override path did not begin with `/` (`not_posix_absolute`).
    NotPosixAbsolute,
    /// Override path contained an interior NUL byte (`contains_nul_byte`).
    ContainsNulByte,
    /// Override path contained an ASCII control byte `< 0x20` or `0x7F` (`contains_control_character`).
    ContainsControlCharacter,
    /// Override path ended with `/` or contained empty (`//`), `.`, or `..` segments (`contains_non_canonical_segment`).
    ContainsNonCanonicalSegment,
    /// Override path targeted the filesystem root `/` (`root_directory_forbidden`).
    RootDirectoryForbidden,
    /// Override path UTF-8 byte length exceeded the admitted `StoreRootPathByteLimit` (`exceeds_path_byte_limit`).
    ExceedsPathByteLimit,
}

/// Two-arm boundary admission return type for [`MacosOverridePathRejectionReason`].
pub type MacosOverridePathRejectionReasonAdmissionReturn =
    Result<MacosOverridePathRejectionReason, MacosPlatformPathsSettingsError>;

/// Boundary constructor parameters for [`MacosStoreRootOverridePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosStoreRootOverridePathConstructorParams {
    /// `ST-02` store root whose override path is being validated.
    pub store_root: StoreRootKind,
    /// Untrusted raw override path candidate.
    pub raw_path: String,
    /// Admitted path-byte ceiling bounding `raw_path.len()`.
    pub path_byte_limit: StoreRootPathByteLimit,
}

/// Validated canonical non-root macOS POSIX absolute store-root override path bounded within an admitted [`StoreRootPathByteLimit`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-VALID
/// // Contract: MacosStoreRootOverridePath::try_new admits canonical non-root macOS POSIX paths within the admitted StoreRootPathByteLimit.
/// // Arrange: StoreRootPathByteLimit of 1024 bytes and canonical macOS Application Support path.
/// // Act: Construct MacosStoreRootOverridePath::try_new and read as_str() and byte_len().
/// // Assert: Returns Ok with exact canonical path and UTF-8 byte length.
/// use adapter_platform_paths_macos::settings::{
///     DEFAULT_MACOS_MAX_PATH_BYTES, MacosPlatformPathsSettingsError, MacosStoreRootOverridePath,
///     MacosStoreRootOverridePathConstructorParams,
/// };
/// use platform_paths_port::declaration::{
///     StoreRootKind, StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParams,
/// };
///
/// // Arrange
/// let limit = StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
///     max_path_bytes: DEFAULT_MACOS_MAX_PATH_BYTES,
/// })
/// .map_err(MacosPlatformPathsSettingsError::InvalidPathByteLimit)?;
/// let raw = "/Users/holder/Library/Application Support/ChainTorrent/config";
///
/// // Act
/// let path = MacosStoreRootOverridePath::try_new(MacosStoreRootOverridePathConstructorParams {
///     store_root: StoreRootKind::Config,
///     raw_path: raw.to_owned(),
///     path_byte_limit: limit,
/// })?;
///
/// // Assert
/// assert_eq!(path.as_str(), raw);
/// assert_eq!(usize::from(path.byte_len()), raw.len());
/// Ok::<(), MacosPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosStoreRootOverridePath {
    /// Private validated canonical POSIX absolute path string.
    pub(super) canonical_posix_path: String,
}

/// Two-arm validation return type for [`MacosStoreRootOverridePath::try_new`].
pub type MacosStoreRootOverridePathReturn =
    Result<MacosStoreRootOverridePath, MacosPlatformPathsSettingsError>;

/// Pre-validated constructor parameters for [`MacosPlatformPathsSettings::from_validated_no_overrides`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMacosPlatformPathsSettingsNoOverridesParams {
    /// Previously validated path-byte ceiling.
    pub path_byte_limit: StoreRootPathByteLimit,
    /// Previously validated adapter call bounds.
    pub call_bounds: PlatformPathsCallBounds,
}

/// Boundary constructor parameters for [`MacosPlatformPathsSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosPlatformPathsSettingsConstructorParams {
    /// Configuration document schema version (must equal [`MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Requested path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_path_bytes: u16,
    /// Adapter call-bounds parameters validated through [`PlatformPathsCallBounds::try_new`].
    pub call_bounds: PlatformPathsCallBoundsConstructorParams,
    /// Optional raw POSIX store-root overrides keyed by [`StoreRootKind`].
    pub store_root_overrides: BTreeMap<StoreRootKind, String>,
}

/// Validated pre-fold configuration for the macOS platform-paths adapter carrying bounded path-byte limit, call bounds, and pairwise distinct non-overlapping `ST-02` store-root overrides (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-JSON-VALID-DEFAULTS
/// // Contract: admit_macos_platform_paths_settings_bytes narrows minimal versioned JSON into MacosPlatformPathsSettings carrying declared macOS operational defaults.
/// // Arrange: Raw UTF-8 JSON bytes carrying schema_version 1 with omitted optional fields.
/// // Act: Admit via admit_macos_platform_paths_settings_bytes.
/// // Assert: Returns Ok carrying DEFAULT_MACOS_MAX_PATH_BYTES and DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS with empty overrides.
/// use adapter_platform_paths_macos::settings::{
///     AdmitMacosPlatformPathsSettingsBytesDeps, AdmitMacosPlatformPathsSettingsBytesParams,
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
///     MacosPlatformPathsSettingsError, admit_macos_platform_paths_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitMacosPlatformPathsSettingsBytesDeps {};
/// let params = AdmitMacosPlatformPathsSettingsBytesParams {};
/// let raw = br#"{"schema_version":1}"#;
///
/// // Act
/// let settings = admit_macos_platform_paths_settings_bytes(&deps, params, raw)?;
///
/// // Assert
/// assert_eq!(settings.schema_version(), 1);
/// assert_eq!(settings.max_path_bytes(), DEFAULT_MACOS_MAX_PATH_BYTES);
/// assert_eq!(
///     settings.call_bounds().deadline_millis(),
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS
/// );
/// assert!(settings.store_root_overrides().is_empty());
/// Ok::<(), MacosPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosPlatformPathsSettings {
    /// Admitted schema version (`MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`).
    pub(super) schema_version: u16,
    /// Admitted path-byte ceiling.
    pub(super) path_byte_limit: StoreRootPathByteLimit,
    /// Admitted adapter call bounds.
    pub(super) call_bounds: PlatformPathsCallBounds,
    /// Pairwise distinct, non-overlapping validated `ST-02` store-root overrides.
    pub(super) store_root_overrides: BTreeMap<StoreRootKind, MacosStoreRootOverridePath>,
}

/// Two-arm validation return type for [`MacosPlatformPathsSettings::try_new`], [`super::admit_macos_platform_paths_settings`], and [`super::admit_macos_platform_paths_settings_bytes`].
pub type MacosPlatformPathsSettingsReturn =
    Result<MacosPlatformPathsSettings, MacosPlatformPathsSettingsError>;

/// Empty collaborator dependencies for [`super::admit_macos_platform_paths_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMacosPlatformPathsSettingsDeps {}

/// Fieldless trusted parameters for [`super::admit_macos_platform_paths_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMacosPlatformPathsSettingsParams {}

/// Four-slot validating standalone function signature for [`super::admit_macos_platform_paths_settings`].
pub type AdmitMacosPlatformPathsSettingsFn = fn(
    &AdmitMacosPlatformPathsSettingsDeps,
    AdmitMacosPlatformPathsSettingsParams,
    serde_json::Value,
) -> MacosPlatformPathsSettingsReturn;

/// Empty collaborator dependencies for [`super::admit_macos_platform_paths_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMacosPlatformPathsSettingsBytesDeps {}

/// Fieldless trusted parameters for [`super::admit_macos_platform_paths_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMacosPlatformPathsSettingsBytesParams {}

/// Four-slot validating standalone function signature for [`super::admit_macos_platform_paths_settings_bytes`].
pub type AdmitMacosPlatformPathsSettingsBytesFn = fn(
    &AdmitMacosPlatformPathsSettingsBytesDeps,
    AdmitMacosPlatformPathsSettingsBytesParams,
    &[u8],
) -> MacosPlatformPathsSettingsReturn;

/// Secret-free, uniquely owned pre-fold configuration refusal for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosPlatformPathsSettingsError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose spelling admission refused the text.
        domain: MacosPlatformPathsSettingsDomain,
    },
    /// Boundary wire code (`0_u8` or out-of-range) matched no member in `domain`.
    UnknownWireCode {
        /// Identifier domain whose wire-code admission refused the byte.
        domain: MacosPlatformPathsSettingsDomain,
        /// Rejected raw wire-code byte.
        wire_code: u8,
    },
    /// Raw JSON byte length exceeded [`MAX_SETTINGS_JSON_BYTES`] prior to parsing (`XA-01`).
    JsonDocumentBytesExceedLimit {
        /// Observed raw payload byte count.
        actual_bytes: usize,
        /// Inclusive byte ceiling (`MAX_SETTINGS_JSON_BYTES`).
        max_allowed: usize,
    },
    /// JSON nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`] (`XA-01`).
    JsonDocumentDepthExceedsLimit {
        /// Inclusive depth ceiling (`MAX_SETTINGS_JSON_DEPTH`).
        max_allowed: usize,
    },
    /// Total JSON value nodes exceeded [`MAX_SETTINGS_JSON_NODES`] (`XA-01`).
    JsonDocumentNodesExceedLimit {
        /// Inclusive node ceiling (`MAX_SETTINGS_JSON_NODES`).
        max_allowed: usize,
    },
    /// A JSON object exceeded [`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`] keys (`XA-01`).
    JsonObjectKeysExceedLimit {
        /// Observed key count on the offending JSON object.
        actual_keys: usize,
        /// Inclusive per-object key ceiling (`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`).
        max_allowed: usize,
    },
    /// A JSON string exceeded [`MAX_SETTINGS_JSON_STRING_BYTES`] UTF-8 bytes (`XA-01`).
    JsonStringBytesExceedLimit {
        /// Observed UTF-8 byte length of the offending string.
        actual_bytes: usize,
        /// Inclusive string byte ceiling (`MAX_SETTINGS_JSON_STRING_BYTES`).
        max_allowed: usize,
    },
    /// A JSON array exceeded [`MAX_SETTINGS_JSON_ARRAY_LEN`] elements (`XA-01`).
    JsonArrayLengthExceedsLimit {
        /// Observed element count of the offending array.
        actual_len: usize,
        /// Inclusive array length ceiling (`MAX_SETTINGS_JSON_ARRAY_LEN`).
        max_allowed: usize,
    },
    /// Raw bytes were invalid UTF-8 or malformed JSON syntax (`XA-01`).
    InvalidJsonSyntax,
    /// Root JSON document was not a JSON object (`XA-01`).
    RootDocumentMustBeObject,
    /// Root JSON object contained an unrecognized top-level key (`XA-01`).
    UnknownTopLevelKey,
    /// Root JSON object omitted required `schema_version` (`XA-01`).
    MissingSchemaVersion,
    /// Document `schema_version` did not match `supported_version` (`XA-01`).
    UnsupportedSchemaVersion {
        /// Rejected schema version value from the document or constructor.
        schema_version: u16,
        /// Sole supported schema version (`MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`).
        supported_version: u16,
    },
    /// A known top-level field carried an unexpected JSON value type or out-of-range integer (`XA-01`).
    InvalidFieldType {
        /// Typed top-level key whose value had an invalid JSON type.
        key: MacosSettingsTopLevelKey,
    },
    /// The `call_bounds` JSON object contained an unrecognized key (`XA-01`).
    UnknownCallBoundsKey,
    /// A known `call_bounds` field carried an unexpected JSON value type or out-of-range integer (`XA-01`).
    InvalidCallBoundsFieldType {
        /// Typed `call_bounds` key whose value had an invalid JSON type.
        key: MacosCallBoundsKey,
    },
    /// An element of `call_bounds.retryable_transient_failures` matched no [`PlatformPathsTransientFailureClass`] (`XA-01`).
    UnknownTransientFailureClassName,
    /// `call_bounds.retryable_transient_failures` repeated a valid [`PlatformPathsTransientFailureClass`] (`XA-01`).
    DuplicateTransientFailureClass {
        /// Duplicated transient failure class.
        failure_class: PlatformPathsTransientFailureClass,
    },
    /// The `store_root_overrides` JSON object contained an unrecognized store-root key (`XA-01`, `ST-02`).
    UnknownStoreRootKey,
    /// An entry in `store_root_overrides` mapped a valid [`StoreRootKind`] to a non-string JSON value (`XA-01`, `ST-02`).
    InvalidStoreRootOverrideValueType {
        /// Store root whose override JSON value was not a string.
        store_root: StoreRootKind,
    },
    /// Path-byte ceiling validation failed inside `platform_paths_port::declaration` (`SI-03`).
    InvalidPathByteLimit(PlatformPathsDeclarationError),
    /// Adapter call-bounds validation failed inside `platform_paths_port::declaration` (`XA-01`).
    InvalidCallBounds(PlatformPathsDeclarationError),
    /// A store-root override path violated macOS canonical POSIX syntax or exceeded `path_byte_limit` (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
    InvalidStoreRootOverridePath {
        /// Store root whose override path was refused.
        store_root: StoreRootKind,
        /// Typed refusal classification without echoing untrusted path text.
        reason: MacosOverridePathRejectionReason,
    },
    /// Two distinct `ST-02` store roots resolved to the same canonical POSIX override path (`SI-05`, `ST-02`).
    CoincidingStoreRootOverrides {
        /// Earlier store root in canonical [`StoreRootKind`] `Ord` order.
        first_root: StoreRootKind,
        /// Later store root in canonical [`StoreRootKind`] `Ord` order.
        second_root: StoreRootKind,
    },
    /// One `ST-02` store-root override path was a strict directory ancestor of another (`SI-05`, `ST-02`).
    OverlappingStoreRootOverrides {
        /// Store root whose override path is the ancestor directory.
        ancestor_root: StoreRootKind,
        /// Store root whose override path nests inside `ancestor_root`.
        descendant_root: StoreRootKind,
    },
}
