//! Constants, closed-set identifiers, settings records, validating function signatures, and secret-free configuration error types for [`super`].

use std::collections::BTreeSet;
use std::fmt;

use credential_store_port::declaration::{CredentialStoreIdentifier, WrappingKeyWidthClass};

/// Non-configurable keystore adapter member identifier fixed to Linux Secret Service.
pub const MEMBER_IDENTIFIER: CredentialStoreIdentifier =
    CredentialStoreIdentifier::LinuxSecretService;

/// Admitted Linux Secret Service settings document schema version (`1`).
pub const SETTINGS_SCHEMA_VERSION_V1: u16 = 1;

/// Pre-parse byte ceiling on raw JSON slices and cumulative string/key byte ceiling on `serde_json::Value` documents (`8 KiB`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 8_192;

/// Explicit-stack iterative nesting depth ceiling for untrusted JSON settings documents (`8`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 8;

/// Maximum JSON value and object-entry visit count during settings admission (`128`).
pub const MAX_SETTINGS_JSON_NODES: usize = 128;

/// Default visible-ASCII keystore namespace label when `"keystore_namespace"` is omitted.
pub const DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.linux_secret_service.v1";

/// Inclusive minimum byte length of a Linux Secret Service D-Bus collection label (`1`).
pub const MIN_COLLECTION_LABEL_BYTES: usize = 1;

/// Inclusive maximum byte length of a Linux Secret Service D-Bus collection label (`64`).
pub const MAX_COLLECTION_LABEL_BYTES: usize = 64;

/// Default Linux Secret Service D-Bus collection label when `"collection_label"` is omitted.
pub const DEFAULT_COLLECTION_LABEL: &str = "chaintorrent_wrapping_keys";

/// Fail-closed default maximum authorized holder principals when `"max_authorized_principals"` is omitted (`1`).
pub const DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = 1;

/// Inclusive minimum per-call deadline in milliseconds (`100 ms`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Default per-call deadline in milliseconds when `"call_deadline_millis"` is omitted (`5_000 ms`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive maximum per-call deadline in milliseconds (`30_000 ms`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Inclusive minimum retry attempts (`0`).
pub const MIN_MAX_RETRY_ATTEMPTS: u8 = 0;

/// Default retry attempts when `"max_retry_attempts"` is omitted (`2`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 2;

/// Inclusive maximum retry attempts (`5`).
pub const MAX_MAX_RETRY_ATTEMPTS: u8 = 5;

/// Inclusive minimum retry backoff delay in milliseconds (`25 ms`).
pub const MIN_RETRY_BACKOFF_MILLIS: u64 = 25;

/// Default retry backoff delay in milliseconds when `"retry_backoff_millis"` is omitted (`150 ms`).
pub const DEFAULT_RETRY_BACKOFF_MILLIS: u64 = 150;

/// Inclusive maximum retry backoff delay in milliseconds (`2_000 ms`).
pub const MAX_RETRY_BACKOFF_MILLIS: u64 = 2_000;

/// Closed schema version identifier for Linux Secret Service settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-MATCHED, BRANCH-TRY-FROM-WIRE-CODE-MATCHED
/// // Contract: LinuxSecretServiceSettingsSchemaVersion::V1 maps bidirectionally to "v1" and wire code 1.
/// // Arrange: LinuxSecretServiceSettingsSchemaVersion::V1.
/// // Act: read name() and wire_code(), and round-trip via try_from_name and try_from_wire_code.
/// // Assert: spelling equals "v1", wire code equals 1, and both decoders return Some(V1).
/// use adapter_credential_store_linux_secret_service::settings::{
///     LinuxSecretServiceSettingsSchemaVersion, SETTINGS_SCHEMA_VERSION_V1,
/// };
///
/// // Arrange
/// let version = LinuxSecretServiceSettingsSchemaVersion::V1;
///
/// // Act
/// let by_name = LinuxSecretServiceSettingsSchemaVersion::try_from_name(version.name());
/// let by_code = LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(version.wire_code());
///
/// // Assert
/// assert_eq!(version.name(), "v1");
/// assert_eq!(version.wire_code(), SETTINGS_SCHEMA_VERSION_V1);
/// assert_eq!(by_name, Some(version));
/// assert_eq!(by_code, Some(version));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServiceSettingsSchemaVersion {
    /// Schema version `1` (`"v1"`, wire code `1_u16`).
    V1,
}

/// Closed Linux Secret Service backend mode identifier.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-MATCHED, BRANCH-TRY-FROM-WIRE-CODE-MATCHED
/// // Contract: LinuxSecretServiceBackendMode::ALL orders variants in ascending Ord and wire codes 1..=2 with round-trip decoders.
/// // Arrange: LinuxSecretServiceBackendMode::ALL.
/// // Act: inspect name(), wire_code(), try_from_name(), and try_from_wire_code() across all variants.
/// // Assert: DbusSecretService ("dbus_secret_service", 1) precedes KernelKeyringFallback ("kernel_keyring_fallback", 2) and round-trips.
/// use adapter_credential_store_linux_secret_service::settings::LinuxSecretServiceBackendMode;
///
/// // Arrange
/// let all = LinuxSecretServiceBackendMode::ALL;
///
/// // Act
/// let pairs = all.map(|mode| (mode.name(), mode.wire_code()));
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("dbus_secret_service", 1_u8),
///         ("kernel_keyring_fallback", 2_u8),
///     ]
/// );
/// assert!(all[0] < all[1]);
/// assert_eq!(LinuxSecretServiceBackendMode::try_from_name("dbus_secret_service"), Some(all[0]));
/// assert_eq!(LinuxSecretServiceBackendMode::try_from_wire_code(2), Some(all[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServiceBackendMode {
    /// Freedesktop Secret Service D-Bus daemon backend (`"dbus_secret_service"`, wire code `1_u8`).
    DbusSecretService,
    /// Linux kernel keyring fallback backend (`"kernel_keyring_fallback"`, wire code `2_u8`).
    KernelKeyringFallback,
}

/// Closed JSON object field identifier for Linux Secret Service settings documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxSecretServiceSettingsField {
    /// Required schema version field (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Optional keystore namespace label field (`"keystore_namespace"`, wire code `2_u8`).
    KeystoreNamespace,
    /// Optional D-Bus collection label field (`"collection_label"`, wire code `3_u8`).
    CollectionLabel,
    /// Optional backend mode field (`"backend_mode"`, wire code `4_u8`).
    BackendMode,
    /// Optional holder-scope principal allowlist ceiling (`"max_authorized_principals"`, wire code `5_u8`).
    MaxAuthorizedPrincipals,
    /// Optional per-call deadline in milliseconds (`"call_deadline_millis"`, wire code `6_u8`).
    CallDeadlineMillis,
    /// Optional retry attempt limit (`"max_retry_attempts"`, wire code `7_u8`).
    MaxRetryAttempts,
    /// Optional retry backoff delay in milliseconds (`"retry_backoff_millis"`, wire code `8_u8`).
    RetryBackoffMillis,
    /// Optional accepted symmetric wrapping-key widths (`"accepted_wrapping_key_widths"`, wire code `9_u8`).
    AcceptedWrappingKeyWidths,
}

/// Constructor parameters for [`LinuxSecretServiceSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxSecretServiceSettingsConstructorParams {
    /// Admitted configuration document schema version.
    pub schema_version: LinuxSecretServiceSettingsSchemaVersion,
    /// Visible-ASCII (`0x21..=0x7E`) keystore namespace label (`1..=128` bytes).
    pub keystore_namespace: String,
    /// Visible-ASCII (`0x21..=0x7E`, excluding `'/'` and `'\\'`) D-Bus collection label (`1..=64` bytes).
    pub collection_label: String,
    /// Linux Secret Service backend mode.
    pub backend_mode: LinuxSecretServiceBackendMode,
    /// Holder-scope principal allowlist ceiling (`1..=64`).
    pub max_authorized_principals: usize,
    /// Per-call deadline in milliseconds (`100..=30_000`).
    pub call_deadline_millis: u64,
    /// Maximum retry attempts (`0..=5`).
    pub max_retry_attempts: u8,
    /// Per-retry backoff delay in milliseconds (`25..=2_000`).
    pub retry_backoff_millis: u64,
    /// Non-empty set of accepted symmetric wrapping-key widths.
    pub accepted_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>,
}

/// Validated holder-scoped Linux Secret Service adapter settings constructed exclusively via [`LinuxSecretServiceSettings::try_new`] or JSON admission.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, BRANCH-BYTES-DELEGATE-ADMISSION, BRANCH-ADMIT-DELEGATE-CONSTRUCTOR, BRANCH-SETTINGS-VALID
/// // Contract: admit_linux_secret_service_settings_bytes admits minimal v1 JSON with fail-closed defaults and fixed LinuxSecretService identity.
/// // Arrange: raw JSON bytes specifying only {"schema_version": 1}.
/// // Act: invoke admit_linux_secret_service_settings_bytes with empty deps and params.
/// // Assert: returns Ok settings with LinuxSecretService identity, default namespace/collection, single-principal ceiling, and both wrapping-key widths.
/// use adapter_credential_store_linux_secret_service::settings::{
///     AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_COLLECTION_LABEL, DEFAULT_KEYSTORE_NAMESPACE,
///     DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS,
///     DEFAULT_RETRY_BACKOFF_MILLIS, LinuxSecretServiceBackendMode,
///     LinuxSecretServiceSettingsError, LinuxSecretServiceSettingsSchemaVersion,
///     MEMBER_IDENTIFIER, admit_linux_secret_service_settings_bytes,
/// };
/// use credential_store_port::declaration::WrappingKeyWidthClass;
///
/// // Arrange
/// let deps = AdmitLinuxSecretServiceSettingsDeps {};
/// let params = AdmitLinuxSecretServiceSettingsParams {};
/// let raw = br#"{"schema_version": 1}"#;
///
/// // Act
/// let settings = admit_linux_secret_service_settings_bytes(&deps, params, raw)?;
///
/// // Assert
/// assert_eq!(settings.member_identifier(), MEMBER_IDENTIFIER);
/// assert_eq!(settings.schema_version(), LinuxSecretServiceSettingsSchemaVersion::V1);
/// assert_eq!(settings.keystore_namespace(), DEFAULT_KEYSTORE_NAMESPACE);
/// assert_eq!(settings.collection_label(), DEFAULT_COLLECTION_LABEL);
/// assert_eq!(settings.backend_mode(), LinuxSecretServiceBackendMode::DbusSecretService);
/// assert_eq!(settings.max_authorized_principals(), DEFAULT_MAX_AUTHORIZED_PRINCIPALS);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// assert_eq!(settings.retry_backoff_millis(), DEFAULT_RETRY_BACKOFF_MILLIS);
/// assert_eq!(settings.accepted_wrapping_key_widths().len(), WrappingKeyWidthClass::ALL.len());
/// Ok::<(), LinuxSecretServiceSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxSecretServiceSettings {
    pub(super) schema_version: LinuxSecretServiceSettingsSchemaVersion,
    pub(super) keystore_namespace: String,
    pub(super) collection_label: String,
    pub(super) backend_mode: LinuxSecretServiceBackendMode,
    pub(super) max_authorized_principals: usize,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_backoff_millis: u64,
    pub(super) accepted_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>,
}

/// Fieldless collaborator slot for [`super::admit_linux_secret_service_settings`] and [`super::admit_linux_secret_service_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLinuxSecretServiceSettingsDeps {}

/// Fieldless parameter slot for [`super::admit_linux_secret_service_settings`] and [`super::admit_linux_secret_service_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLinuxSecretServiceSettingsParams {}

/// Two-arm return type for Linux Secret Service settings validation and admission.
pub type AdmitLinuxSecretServiceSettingsReturn =
    Result<LinuxSecretServiceSettings, LinuxSecretServiceSettingsError>;

/// Standalone function-pointer alias for [`super::admit_linux_secret_service_settings`].
pub type AdmitLinuxSecretServiceSettingsFn = fn(
    &AdmitLinuxSecretServiceSettingsDeps,
    AdmitLinuxSecretServiceSettingsParams,
    serde_json::Value,
) -> AdmitLinuxSecretServiceSettingsReturn;

/// Standalone function-pointer alias for [`super::admit_linux_secret_service_settings_bytes`].
pub type AdmitLinuxSecretServiceSettingsBytesFn =
    for<'a> fn(
        &AdmitLinuxSecretServiceSettingsDeps,
        AdmitLinuxSecretServiceSettingsParams,
        &'a [u8],
    ) -> AdmitLinuxSecretServiceSettingsReturn;

/// Secret-free pre-fold configuration refusal for Linux Secret Service adapter settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceSettingsError {
    /// Raw JSON slice or cumulative JSON string/key bytes exceeded [`MAX_SETTINGS_JSON_BYTES`].
    JsonByteLengthExceedsMaximum {
        /// Actual byte length observed.
        actual_byte_length: usize,
        /// Inclusive maximum allowed byte length (`8_192`).
        max_byte_length: usize,
    },
    /// Raw bytes failed UTF-8 or JSON syntax parsing without exposing raw input bytes.
    InvalidJsonSyntax {
        /// One-based line number reported by `serde_json`.
        line: usize,
        /// One-based column number reported by `serde_json`.
        column: usize,
    },
    /// JSON nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsMaximum {
        /// Inclusive maximum allowed nesting depth (`8`).
        max_depth: usize,
    },
    /// JSON value and object-entry visit count exceeded [`MAX_SETTINGS_JSON_NODES`].
    JsonNodeCountExceedsMaximum {
        /// Inclusive maximum allowed node count (`128`).
        max_nodes: usize,
    },
    /// Top-level JSON document was not a JSON object.
    RootMustBeJsonObject,
    /// Top-level JSON object contained an unrecognized setting field key.
    UnknownSettingField {
        /// Byte length of the unrecognized key (never echoing raw key text).
        field_name_byte_length: usize,
    },
    /// Required settings field was absent from the JSON object.
    MissingRequiredField {
        /// Closed identifier of the missing required field.
        field: LinuxSecretServiceSettingsField,
    },
    /// Settings field carried an incompatible JSON value type.
    InvalidFieldType {
        /// Closed identifier of the mistyped field.
        field: LinuxSecretServiceSettingsField,
    },
    /// `"schema_version"` carried an undeclared schema version spelling or wire code.
    UnsupportedSchemaVersion,
    /// `"backend_mode"` carried an undeclared backend mode spelling or wire code.
    UnsupportedBackendMode,
    /// Keystore namespace label was empty.
    EmptyKeystoreNamespace,
    /// Keystore namespace label exceeded `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`128`).
    KeystoreNamespaceExceedsMaximum {
        /// Actual byte length supplied.
        actual_byte_length: usize,
        /// Inclusive maximum allowed byte length (`128`).
        max_byte_length: usize,
    },
    /// Keystore namespace label contained a byte outside visible ASCII `0x21..=0x7E`.
    InvalidKeystoreNamespaceByte {
        /// Zero-based byte offset of the earliest offending byte.
        byte_offset: usize,
        /// Offending byte value outside `0x21..=0x7E`.
        offending_byte: u8,
    },
    /// D-Bus collection label was empty.
    EmptyCollectionLabel,
    /// D-Bus collection label exceeded [`MAX_COLLECTION_LABEL_BYTES`] (`64`).
    CollectionLabelExceedsMaximum {
        /// Actual byte length supplied.
        actual_byte_length: usize,
        /// Inclusive maximum allowed byte length (`64`).
        max_byte_length: usize,
    },
    /// D-Bus collection label contained a byte outside visible ASCII `0x21..=0x7E` or `'/'` / `'\\'`.
    InvalidCollectionLabelByte {
        /// Zero-based byte offset of the earliest offending byte.
        byte_offset: usize,
        /// Offending byte value.
        offending_byte: u8,
    },
    /// Holder-scope principal allowlist ceiling fell outside `1..=64`.
    MaxAuthorizedPrincipalsOutOfRange {
        /// Actual unsigned integer value supplied.
        actual: u64,
        /// Inclusive minimum allowed principal count (`1`).
        min: usize,
        /// Inclusive maximum allowed principal count (`64`).
        max: usize,
    },
    /// Per-call deadline fell outside `100..=30_000` milliseconds.
    CallDeadlineMillisOutOfRange {
        /// Actual deadline supplied in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed deadline (`100`).
        min_millis: u64,
        /// Inclusive maximum allowed deadline (`30_000`).
        max_millis: u64,
    },
    /// Maximum retry attempts exceeded `5`.
    MaxRetryAttemptsOutOfRange {
        /// Actual unsigned retry count supplied.
        actual: u64,
        /// Inclusive minimum allowed retry count (`0`).
        min: u8,
        /// Inclusive maximum allowed retry count (`5`).
        max: u8,
    },
    /// Per-retry backoff delay fell outside `25..=2_000` milliseconds.
    RetryBackoffMillisOutOfRange {
        /// Actual backoff delay supplied in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed backoff (`25`).
        min_millis: u64,
        /// Inclusive maximum allowed backoff (`2_000`).
        max_millis: u64,
    },
    /// Cumulative retry backoff (`max_retry_attempts * retry_backoff_millis`) exceeded `call_deadline_millis`.
    RetryBudgetExceedsCallDeadline {
        /// Computed cumulative backoff in milliseconds.
        total_backoff_millis: u64,
        /// Configured per-call deadline in milliseconds.
        call_deadline_millis: u64,
    },
    /// `"accepted_wrapping_key_widths"` was empty.
    EmptyAcceptedWrappingKeyWidths,
    /// `"accepted_wrapping_key_widths"` contained an unrecognized wrapping-key width spelling.
    UnsupportedWrappingKeyWidth {
        /// Zero-based index of the earliest unrecognized element.
        element_index: usize,
    },
    /// `"accepted_wrapping_key_widths"` repeated a wrapping-key width class.
    DuplicateWrappingKeyWidth {
        /// Closed identifier of the duplicated wrapping-key width class.
        width: WrappingKeyWidthClass,
    },
}

impl fmt::Display for LinuxSecretServiceSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::JsonByteLengthExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "settings JSON byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidJsonSyntax { line, column } => {
                write!(
                    f,
                    "settings JSON syntax error at line {line}, column {column}"
                )
            }
            Self::JsonDepthExceedsMaximum { max_depth } => {
                write!(f, "settings JSON nesting depth exceeds maximum {max_depth}")
            }
            Self::JsonNodeCountExceedsMaximum { max_nodes } => {
                write!(f, "settings JSON node count exceeds maximum {max_nodes}")
            }
            Self::RootMustBeJsonObject => f.write_str("settings JSON root must be an object"),
            Self::UnknownSettingField {
                field_name_byte_length,
            } => write!(
                f,
                "settings JSON contains unrecognized field of byte length {field_name_byte_length}"
            ),
            Self::MissingRequiredField { field } => {
                write!(f, "settings JSON missing required field {}", field.name())
            }
            Self::InvalidFieldType { field } => {
                write!(
                    f,
                    "settings JSON field {} has invalid value type",
                    field.name()
                )
            }
            Self::UnsupportedSchemaVersion => {
                f.write_str("settings JSON specifies unsupported schema_version")
            }
            Self::UnsupportedBackendMode => {
                f.write_str("settings JSON specifies unsupported backend_mode")
            }
            Self::EmptyKeystoreNamespace => f.write_str("keystore_namespace must not be empty"),
            Self::KeystoreNamespaceExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => {
                write!(
                    f,
                    "keystore_namespace byte length {actual_byte_length} exceeds maximum {max_byte_length}"
                )
            }
            Self::InvalidKeystoreNamespaceByte {
                byte_offset,
                offending_byte,
            } => write!(
                f,
                "keystore_namespace contains invalid byte 0x{offending_byte:02X} at offset {byte_offset}"
            ),
            Self::EmptyCollectionLabel => f.write_str("collection_label must not be empty"),
            Self::CollectionLabelExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "collection_label byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidCollectionLabelByte {
                byte_offset,
                offending_byte,
            } => write!(
                f,
                "collection_label contains invalid byte 0x{offending_byte:02X} at offset {byte_offset}"
            ),
            Self::MaxAuthorizedPrincipalsOutOfRange { actual, min, max } => write!(
                f,
                "max_authorized_principals {actual} outside allowed range {min}..={max}"
            ),
            Self::CallDeadlineMillisOutOfRange {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call_deadline_millis {actual_millis} outside allowed range {min_millis}..={max_millis}"
            ),
            Self::MaxRetryAttemptsOutOfRange { actual, min, max } => {
                write!(
                    f,
                    "max_retry_attempts {actual} outside allowed range {min}..={max}"
                )
            }
            Self::RetryBackoffMillisOutOfRange {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "retry_backoff_millis {actual_millis} outside allowed range {min_millis}..={max_millis}"
            ),
            Self::RetryBudgetExceedsCallDeadline {
                total_backoff_millis,
                call_deadline_millis,
            } => {
                write!(
                    f,
                    "cumulative retry backoff {total_backoff_millis} ms exceeds call_deadline_millis {call_deadline_millis} ms"
                )
            }
            Self::EmptyAcceptedWrappingKeyWidths => {
                f.write_str("accepted_wrapping_key_widths must not be empty")
            }
            Self::UnsupportedWrappingKeyWidth { element_index } => write!(
                f,
                "accepted_wrapping_key_widths element at index {element_index} is unsupported"
            ),
            Self::DuplicateWrappingKeyWidth { width } => {
                write!(
                    f,
                    "accepted_wrapping_key_widths duplicates {}",
                    width.name()
                )
            }
        }
    }
}

impl std::error::Error for LinuxSecretServiceSettingsError {}
