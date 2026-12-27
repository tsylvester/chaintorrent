//! Public interface surface for [`super`]: declared constants, closed-set identifiers, owned validated settings types, parameter structs, return aliases, and pre-fold configuration refusal error.

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
    StoreRootPathByteLimit,
};

/// Sole admitted configuration document schema version; omitted or mismatched versions fail closed.
pub const WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION: u16 = 1;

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

/// Declared Windows path-byte ceiling applied when `max_path_bytes` is omitted (`SI-03`).
pub const DEFAULT_WINDOWS_MAX_PATH_BYTES: u16 = 4_096;

/// Declared per-call Windows OS discovery deadline in milliseconds applied when `call_bounds.deadline_millis` is omitted.
pub const DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS: u64 = 2_000;

/// Declared bounded non-irreversible retry budget applied when `call_bounds.max_retry_attempts` is omitted.
pub const DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS: u8 = 2;

/// Declared base retry backoff in milliseconds applied when `call_bounds.retry_base_backoff_millis` is omitted under nonzero retries.
pub const DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS: u64 = 50;

/// Closed domain identifier typing closed-set admission refusals across [`super`] without holding closed-set names as text.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-WINDOWS-SETTINGS-CLOSED-SET-ORDER, BRANCH-WINDOWS-SETTINGS-IDENTIFIER-SPELLING, BRANCH-WINDOWS-SETTINGS-IDENTIFIER-WIRE-CODE, BRANCH-WINDOWS-SETTINGS-ADMIT-NAME-VALID, BRANCH-WINDOWS-SETTINGS-ADMIT-WIRE-CODE-VALID
/// // Contract: WindowsPlatformPathsSettingsDomain exposes canonical snake-case names and 1..=4 wire codes with total boundary admission.
/// // Arrange: WindowsPlatformPathsSettingsDomain::TopLevelKey alongside independent literals "top_level_key" and 2_u8.
/// // Act: inspect name() and wire_code(), and admit "top_level_key" and 2_u8 via try_from_name and try_from_wire_code.
/// // Assert: name() is "top_level_key", wire_code() is 2_u8, and both boundary admissions return Ok(TopLevelKey).
/// use adapter_platform_paths_windows::settings::{
///     WindowsPlatformPathsSettingsDomain, WindowsPlatformPathsSettingsError,
/// };
///
/// // Arrange
/// let domain = WindowsPlatformPathsSettingsDomain::TopLevelKey;
///
/// // Act
/// let spelling = domain.name();
/// let code = domain.wire_code();
/// let by_name = WindowsPlatformPathsSettingsDomain::try_from_name("top_level_key")?;
/// let by_code = WindowsPlatformPathsSettingsDomain::try_from_wire_code(2_u8)?;
///
/// // Assert
/// assert_eq!(spelling, "top_level_key");
/// assert_eq!(code, 2_u8);
/// assert_eq!(by_name, WindowsPlatformPathsSettingsDomain::TopLevelKey);
/// assert_eq!(by_code, WindowsPlatformPathsSettingsDomain::TopLevelKey);
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsPlatformPathsSettingsDomain {
    /// Domain for [`WindowsPlatformPathsSettingsDomain`] (`settings_domain`, `1_u8`).
    SettingsDomain,
    /// Domain for [`WindowsSettingsTopLevelKey`] (`top_level_key`, `2_u8`).
    TopLevelKey,
    /// Domain for [`WindowsCallBoundsKey`] (`call_bounds_key`, `3_u8`).
    CallBoundsKey,
    /// Domain for [`WindowsOverridePathRejectionReason`] (`override_path_rejection_reason`, `4_u8`).
    OverridePathRejectionReason,
}

/// Two-arm boundary admission return type for [`WindowsPlatformPathsSettingsDomain`].
pub type WindowsPlatformPathsSettingsDomainAdmissionReturn =
    Result<WindowsPlatformPathsSettingsDomain, WindowsPlatformPathsSettingsError>;

/// Closed identifier naming every admitted root JSON object key for Windows platform-paths settings (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsSettingsTopLevelKey {
    /// Required document schema version (`schema_version`, `1_u8`).
    SchemaVersion,
    /// Optional path-byte ceiling (`max_path_bytes`, `2_u8`).
    MaxPathBytes,
    /// Optional operational call bounds sub-object (`call_bounds`, `3_u8`).
    CallBounds,
    /// Optional `ST-02` store-root override map (`store_root_overrides`, `4_u8`).
    StoreRootOverrides,
}

/// Two-arm boundary admission return type for [`WindowsSettingsTopLevelKey`].
pub type WindowsSettingsTopLevelKeyAdmissionReturn =
    Result<WindowsSettingsTopLevelKey, WindowsPlatformPathsSettingsError>;

/// Closed identifier naming every admitted key inside the `call_bounds` JSON object (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsCallBoundsKey {
    /// Per-call OS discovery deadline in milliseconds (`deadline_millis`, `1_u8`).
    DeadlineMillis,
    /// Maximum bounded retry attempts (`max_retry_attempts`, `2_u8`).
    MaxRetryAttempts,
    /// Base retry backoff in milliseconds (`retry_base_backoff_millis`, `3_u8`).
    RetryBaseBackoffMillis,
    /// Retryable transient failure classes (`retryable_transient_failures`, `4_u8`).
    RetryableTransientFailures,
}

/// Two-arm boundary admission return type for [`WindowsCallBoundsKey`].
pub type WindowsCallBoundsKeyAdmissionReturn =
    Result<WindowsCallBoundsKey, WindowsPlatformPathsSettingsError>;

/// Closed classification of Windows drive-letter override-path syntax and bound refusals without echoing untrusted path text (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsOverridePathRejectionReason {
    /// Override path string was empty (`empty_path`, `1_u8`).
    EmptyPath,
    /// Override path did not begin with an ASCII drive letter followed by `:\` (`not_windows_absolute`, `2_u8`).
    NotWindowsAbsolute,
    /// Override path contained an interior NUL byte (`contains_nul_byte`, `3_u8`).
    ContainsNulByte,
    /// Override path contained an ASCII control character `< 0x20` or `0x7F` (`contains_control_character`, `4_u8`).
    ContainsControlCharacter,
    /// Override path contained a trailing `\`, `/`, empty, `.`, `..`, forbidden-character, trailing space/dot, or reserved DOS device segment (`contains_non_canonical_segment`, `5_u8`).
    ContainsNonCanonicalSegment,
    /// Override path named a bare drive root such as `C:\` (`root_directory_forbidden`, `6_u8`).
    RootDirectoryForbidden,
    /// Override path UTF-8 byte length exceeded the admitted `StoreRootPathByteLimit` (`exceeds_path_byte_limit`, `7_u8`).
    ExceedsPathByteLimit,
}

/// Two-arm boundary admission return type for [`WindowsOverridePathRejectionReason`].
pub type WindowsOverridePathRejectionReasonAdmissionReturn =
    Result<WindowsOverridePathRejectionReason, WindowsPlatformPathsSettingsError>;

/// Boundary constructor parameters for [`WindowsStoreRootOverridePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsStoreRootOverridePathConstructorParams {
    /// Which `ST-02` store root this override path targets.
    pub store_root: StoreRootKind,
    /// Untrusted candidate Windows drive-letter absolute path string.
    pub raw_path: String,
    /// Validated maximum UTF-8 path-byte ceiling.
    pub path_byte_limit: StoreRootPathByteLimit,
}

/// Validated canonical non-root Windows drive-letter absolute path for an `ST-02` store-root override (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-VALID
/// // Contract: WindowsStoreRootOverridePath::try_new admits a canonical non-root Windows drive-letter path within path_byte_limit and exposes as_str and byte_len infallibly.
/// // Arrange: StoreRootKind::PlaintextCas, path "D:\\ChainTorrent\\Cas", and StoreRootPathByteLimit::max_limit().
/// // Act: construct WindowsStoreRootOverridePath via try_new and inspect as_str() and byte_len().
/// // Assert: as_str() equals "D:\\ChainTorrent\\Cas" and byte_len() equals 19_u16.
/// use adapter_platform_paths_windows::settings::{
///     WindowsPlatformPathsSettingsError, WindowsStoreRootOverridePath,
///     WindowsStoreRootOverridePathConstructorParams,
/// };
/// use platform_paths_port::declaration::{StoreRootKind, StoreRootPathByteLimit};
///
/// // Arrange
/// let params = WindowsStoreRootOverridePathConstructorParams {
///     store_root: StoreRootKind::PlaintextCas,
///     raw_path: String::from(r"D:\ChainTorrent\Cas"),
///     path_byte_limit: StoreRootPathByteLimit::max_limit(),
/// };
///
/// // Act
/// let override_path = WindowsStoreRootOverridePath::try_new(params)?;
///
/// // Assert
/// assert_eq!(override_path.as_str(), r"D:\ChainTorrent\Cas");
/// assert_eq!(override_path.byte_len(), 19_u16);
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsStoreRootOverridePath {
    /// Private validated canonical Windows drive-letter absolute path.
    pub(super) canonical_windows_path: String,
}

/// Two-arm validation return type for [`WindowsStoreRootOverridePath::try_new`].
pub type WindowsStoreRootOverridePathReturn =
    Result<WindowsStoreRootOverridePath, WindowsPlatformPathsSettingsError>;

/// Pre-validated constructor parameters for [`WindowsPlatformPathsSettings::from_validated_no_overrides`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedWindowsPlatformPathsSettingsNoOverridesParams {
    /// Previously validated Windows path-byte ceiling.
    pub path_byte_limit: StoreRootPathByteLimit,
    /// Previously validated operational OS discovery call bounds.
    pub call_bounds: PlatformPathsCallBounds,
}

/// Boundary constructor parameters for [`WindowsPlatformPathsSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsSettingsConstructorParams {
    /// Settings document schema version (must equal [`WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Requested path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_path_bytes: u16,
    /// Raw operational call-bounds parameters validated through [`PlatformPathsCallBounds::try_new`].
    pub call_bounds: PlatformPathsCallBoundsConstructorParams,
    /// Candidate `ST-02` store-root override paths validated for canonical Windows syntax and ASCII case-folded non-coincidence/non-overlap.
    pub store_root_overrides: BTreeMap<StoreRootKind, String>,
}

/// Validated pre-fold Windows platform-paths settings carrying path-byte ceiling, call bounds, and pairwise distinct non-overlapping `ST-02` store-root overrides (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-JSON-VALID-DEFAULTS
/// // Contract: admit_windows_platform_paths_settings_bytes admits a minimal schema_version: 1 JSON payload applying declared Windows operational defaults.
/// // Arrange: raw UTF-8 JSON bytes `{"schema_version": 1}`.
/// // Act: call admit_windows_platform_paths_settings_bytes.
/// // Assert: returns Ok settings with schema_version 1, DEFAULT_WINDOWS_MAX_PATH_BYTES, DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS, and zero overrides.
/// use adapter_platform_paths_windows::settings::{
///     AdmitWindowsPlatformPathsSettingsBytesDeps, AdmitWindowsPlatformPathsSettingsBytesParams,
///     DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_WINDOWS_MAX_PATH_BYTES,
///     WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettingsError,
///     admit_windows_platform_paths_settings_bytes,
/// };
/// use platform_paths_port::declaration::StoreRootKind;
///
/// // Arrange
/// let deps = AdmitWindowsPlatformPathsSettingsBytesDeps {};
/// let params = AdmitWindowsPlatformPathsSettingsBytesParams {};
/// let raw = br#"{"schema_version": 1}"#;
///
/// // Act
/// let settings = admit_windows_platform_paths_settings_bytes(&deps, params, raw)?;
///
/// // Assert
/// assert_eq!(
///     settings.schema_version(),
///     WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
/// );
/// assert_eq!(settings.max_path_bytes(), DEFAULT_WINDOWS_MAX_PATH_BYTES);
/// assert_eq!(
///     settings.call_bounds().deadline_millis(),
///     DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS
/// );
/// assert!(settings.store_root_overrides().is_empty());
/// assert_eq!(settings.override_for(StoreRootKind::Config), None);
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsSettings {
    /// Admitted settings schema version.
    pub(super) schema_version: u16,
    /// Admitted Windows path-byte ceiling.
    pub(super) path_byte_limit: StoreRootPathByteLimit,
    /// Admitted operational OS discovery call bounds.
    pub(super) call_bounds: PlatformPathsCallBounds,
    /// Admitted pairwise distinct, non-overlapping `ST-02` store-root overrides.
    pub(super) store_root_overrides: BTreeMap<StoreRootKind, WindowsStoreRootOverridePath>,
}

/// Two-arm validation return type for [`WindowsPlatformPathsSettings::try_new`] and settings admission functions.
pub type WindowsPlatformPathsSettingsReturn =
    Result<WindowsPlatformPathsSettings, WindowsPlatformPathsSettingsError>;

/// Collaborator dependency slot for [`super::admit_windows_platform_paths_settings`] (fieldless: pure pre-fold validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsPlatformPathsSettingsDeps {}

/// Trusted parameter slot for [`super::admit_windows_platform_paths_settings`] (fieldless).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsPlatformPathsSettingsParams {}

/// Four-slot validating standalone function signature for [`super::admit_windows_platform_paths_settings`].
pub type AdmitWindowsPlatformPathsSettingsFn = fn(
    &AdmitWindowsPlatformPathsSettingsDeps,
    AdmitWindowsPlatformPathsSettingsParams,
    serde_json::Value,
) -> WindowsPlatformPathsSettingsReturn;

/// Collaborator dependency slot for [`super::admit_windows_platform_paths_settings_bytes`] (fieldless: pure pre-fold validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsPlatformPathsSettingsBytesDeps {}

/// Trusted parameter slot for [`super::admit_windows_platform_paths_settings_bytes`] (fieldless).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsPlatformPathsSettingsBytesParams {}

/// Four-slot validating standalone function signature for [`super::admit_windows_platform_paths_settings_bytes`].
pub type AdmitWindowsPlatformPathsSettingsBytesFn =
    for<'a> fn(
        &AdmitWindowsPlatformPathsSettingsBytesDeps,
        AdmitWindowsPlatformPathsSettingsBytesParams,
        &'a [u8],
    ) -> WindowsPlatformPathsSettingsReturn;

/// Secret-free, uniquely owned pre-fold configuration refusal for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsPlatformPathsSettingsError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose spelling admission refused the text.
        domain: WindowsPlatformPathsSettingsDomain,
    },
    /// Boundary wire code (`0_u8` or out-of-range) matched no member in `domain`.
    UnknownWireCode {
        /// Identifier domain whose wire-code admission refused the byte.
        domain: WindowsPlatformPathsSettingsDomain,
        /// Rejected raw wire-code byte.
        wire_code: u8,
    },
    /// Raw JSON document byte length exceeded [`MAX_SETTINGS_JSON_BYTES`] prior to parsing (`XA-01`).
    JsonDocumentBytesExceedLimit {
        /// Observed raw byte length.
        actual_bytes: usize,
        /// Inclusive byte ceiling (`MAX_SETTINGS_JSON_BYTES`).
        max_allowed: usize,
    },
    /// JSON document nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`] (`XA-01`).
    JsonDocumentDepthExceedsLimit {
        /// Inclusive depth ceiling (`MAX_SETTINGS_JSON_DEPTH`).
        max_allowed: usize,
    },
    /// JSON document total value-node count exceeded [`MAX_SETTINGS_JSON_NODES`] (`XA-01`).
    JsonDocumentNodesExceedLimit {
        /// Inclusive node-count ceiling (`MAX_SETTINGS_JSON_NODES`).
        max_allowed: usize,
    },
    /// A JSON object contained more keys than [`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`] (`XA-01`).
    JsonObjectKeysExceedLimit {
        /// Observed key count in the offending object.
        actual_keys: usize,
        /// Inclusive key-count ceiling (`MAX_SETTINGS_JSON_KEYS_PER_OBJECT`).
        max_allowed: usize,
    },
    /// A JSON string exceeded [`MAX_SETTINGS_JSON_STRING_BYTES`] UTF-8 bytes (`XA-01`).
    JsonStringBytesExceedLimit {
        /// Observed UTF-8 byte length of the offending string.
        actual_bytes: usize,
        /// Inclusive string byte ceiling (`MAX_SETTINGS_JSON_STRING_BYTES`).
        max_allowed: usize,
    },
    /// A JSON array contained more elements than [`MAX_SETTINGS_JSON_ARRAY_LEN`] (`XA-01`).
    JsonArrayLengthExceedsLimit {
        /// Observed array element count.
        actual_len: usize,
        /// Inclusive array length ceiling (`MAX_SETTINGS_JSON_ARRAY_LEN`).
        max_allowed: usize,
    },
    /// Raw input bytes were not valid UTF-8 or valid JSON syntax (`XA-01`).
    InvalidJsonSyntax,
    /// Top-level JSON document was not a JSON object (`XA-01`).
    RootDocumentMustBeObject,
    /// Root JSON object contained an unrecognized top-level key (`XA-01`).
    UnknownTopLevelKey,
    /// Root JSON object omitted required `schema_version` (`XA-01`).
    MissingSchemaVersion,
    /// Settings `schema_version` did not equal [`WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`] (`XA-01`).
    UnsupportedSchemaVersion {
        /// Rejected schema version value.
        schema_version: u16,
        /// Sole supported schema version (`WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`).
        supported_version: u16,
    },
    /// A known top-level field carried an invalid JSON type or out-of-range integer (`XA-01`).
    InvalidFieldType {
        /// Typed top-level key whose value had the wrong JSON type.
        key: WindowsSettingsTopLevelKey,
    },
    /// The `call_bounds` JSON object contained an unrecognized key (`XA-01`).
    UnknownCallBoundsKey,
    /// A known `call_bounds` field carried an invalid JSON type or out-of-range integer (`XA-01`).
    InvalidCallBoundsFieldType {
        /// Typed `call_bounds` key whose value had the wrong JSON type.
        key: WindowsCallBoundsKey,
    },
    /// An element of `retryable_transient_failures` matched no [`PlatformPathsTransientFailureClass`] spelling (`XA-01`).
    UnknownTransientFailureClassName,
    /// `retryable_transient_failures` repeated a valid [`PlatformPathsTransientFailureClass`] member (`XA-01`).
    DuplicateTransientFailureClass {
        /// Duplicated transient failure class.
        failure_class: PlatformPathsTransientFailureClass,
    },
    /// The `store_root_overrides` JSON object contained an unrecognized store-root key (`XA-01`, `ST-02`).
    UnknownStoreRootKey,
    /// A known `store_root_overrides` entry mapped to a non-string JSON value (`XA-01`, `ST-02`).
    InvalidStoreRootOverrideValueType {
        /// Store-root key whose override value was not a JSON string.
        store_root: StoreRootKind,
    },
    /// Path-byte ceiling validation failed in [`StoreRootPathByteLimit::try_new`] (`XA-01`, `SI-03`).
    InvalidPathByteLimit(PlatformPathsDeclarationError),
    /// Call-bounds validation failed in [`PlatformPathsCallBounds::try_new`] (`XA-01`).
    InvalidCallBounds(PlatformPathsDeclarationError),
    /// An `ST-02` store-root override path failed Windows canonical path or byte-limit admission (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
    InvalidStoreRootOverridePath {
        /// Store root whose override path was rejected.
        store_root: StoreRootKind,
        /// Closed rejection classification without untrusted path text.
        reason: WindowsOverridePathRejectionReason,
    },
    /// Two distinct `ST-02` store roots resolved to equal canonical Windows paths under ASCII case-folding (`SI-05`, `ST-02`).
    CoincidingStoreRootOverrides {
        /// Earlier store root in canonical [`StoreRootKind`] `Ord` order.
        first_root: StoreRootKind,
        /// Later store root in canonical [`StoreRootKind`] `Ord` order.
        second_root: StoreRootKind,
    },
    /// One `ST-02` store root was a strict directory ancestor of another under ASCII case-folding (`SI-05`, `ST-02`).
    OverlappingStoreRootOverrides {
        /// Store root whose path was a strict directory ancestor.
        ancestor_root: StoreRootKind,
        /// Store root nested inside `ancestor_root`.
        descendant_root: StoreRootKind,
    },
}
