//! Constants, closed-set identifiers, owned settings types, validating admission signatures, and error surface for [`super`].

use credential_store_port::declaration::{CredentialStoreIdentifier, MIN_HOLDER_SCOPE_PRINCIPALS};

/// Fixed operating-system credential-store member identifier for macOS Keychain (`"macos_keychain"`, tag `1_u8`).
pub const MACOS_KEYCHAIN_MEMBER_IDENTIFIER: CredentialStoreIdentifier =
    CredentialStoreIdentifier::MacosKeychain;

/// Fixed non-synchronizable macOS Keychain policy (`false`; items never sync to iCloud Keychain).
pub const MACOS_KEYCHAIN_SYNCHRONIZABLE: bool = false;

/// Fixed non-persistence policy for decrypted credentials and piece-group keys (`false`; memory-only).
pub const MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL: bool = false;

/// Pre-parse raw UTF-8 byte ceiling and structural `serde_json::Value` byte-budget ceiling (`8_192`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 8_192;

/// Maximum JSON container nesting depth walked before field admission (`4`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Maximum total JSON value nodes visited across a settings document before field admission (`64`).
pub const MAX_SETTINGS_JSON_NODES: usize = 64;

/// Fail-closed default macOS Keychain service namespace (`44` visible ASCII bytes).
pub const DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.credential-store.macos-keychain";

/// Fail-closed least-authority single-holder default principal ceiling (`1`).
pub const DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = MIN_HOLDER_SCOPE_PRINCIPALS;

/// Inclusive minimum per-call macOS Keychain operation deadline in milliseconds (`100`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Fail-closed default per-call macOS Keychain operation deadline in milliseconds (`5_000`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive maximum per-call macOS Keychain operation deadline in milliseconds (`30_000`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Fail-closed default requiring OS user-presence access control on sensitive Keychain operations (`true`).
pub const DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS: bool = true;

/// Closed schema-version identifier for macOS Keychain settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE, BRANCH-SCHEMA-VERSION-FROM-NAME-VALID, BRANCH-SCHEMA-VERSION-FROM-WIRE-CODE-VALID
/// // Contract: MacosKeychainSettingsSchemaVersion::V1 maps to "v1" and wire code 1 and round-trips through try_from_name and try_from_wire_code.
/// // Arrange: MacosKeychainSettingsSchemaVersion::V1.
/// // Act: read name() and wire_code() and parse both back via try_from_name and try_from_wire_code.
/// // Assert: name is "v1", wire_code is 1_u8, and both parsers return Ok(V1).
/// use adapter_credential_store_macos_keychain::settings::{
///     MacosKeychainSettingsError, MacosKeychainSettingsSchemaVersion,
/// };
///
/// // Arrange
/// let version = MacosKeychainSettingsSchemaVersion::V1;
///
/// // Act
/// let by_name = MacosKeychainSettingsSchemaVersion::try_from_name(version.name())?;
/// let by_code = MacosKeychainSettingsSchemaVersion::try_from_wire_code(version.wire_code())?;
///
/// // Assert
/// assert_eq!(version.name(), "v1");
/// assert_eq!(version.wire_code(), 1_u8);
/// assert_eq!(by_name, MacosKeychainSettingsSchemaVersion::V1);
/// assert_eq!(by_code, MacosKeychainSettingsSchemaVersion::V1);
/// Ok::<(), MacosKeychainSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Closed `ThisDeviceOnly` macOS Keychain accessibility policy restricting items strictly to the local device.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-ACCESSIBILITY-SPELLING-AND-WIRE-CODE, BRANCH-ACCESSIBILITY-LOCKED-BACKGROUND-READ
/// // Contract: MacosKeychainAccessibilityPolicy exposes canonical snake-case names, wire codes 1..=2, and locked-background-read permissions.
/// // Arrange: both variants from MacosKeychainAccessibilityPolicy::ALL.
/// // Act: read name(), wire_code(), and permits_locked_background_daemon_read() on each variant.
/// // Assert: WhenUnlockedThisDeviceOnly returns false for background reads; AfterFirstUnlockThisDeviceOnly returns true.
/// use adapter_credential_store_macos_keychain::settings::MacosKeychainAccessibilityPolicy;
///
/// // Arrange
/// let all = MacosKeychainAccessibilityPolicy::ALL;
///
/// // Act
/// let summary = all.map(|policy| {
///     (
///         policy.name(),
///         policy.wire_code(),
///         policy.permits_locked_background_daemon_read(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     summary,
///     [
///         ("when_unlocked_this_device_only", 1_u8, false),
///         ("after_first_unlock_this_device_only", 2_u8, true),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainAccessibilityPolicy {
    /// Accessible only while the local device is unlocked (`"when_unlocked_this_device_only"`, wire code `1_u8`).
    WhenUnlockedThisDeviceOnly,
    /// Accessible after first unlock on the local device for background daemon reads (`"after_first_unlock_this_device_only"`, wire code `2_u8`).
    AfterFirstUnlockThisDeviceOnly,
}

/// Closed set of recognized JSON object keys in a macOS Keychain settings document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosKeychainSettingsField {
    /// Required schema version key (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Optional Keychain service namespace key (`"keystore_namespace"`, wire code `2_u8`).
    KeystoreNamespace,
    /// Optional `ThisDeviceOnly` accessibility policy key (`"keychain_accessibility"`, wire code `3_u8`).
    KeychainAccessibility,
    /// Optional authorized holder principal cardinality ceiling key (`"max_authorized_principals"`, wire code `4_u8`).
    MaxAuthorizedPrincipals,
    /// Optional per-call deadline in milliseconds key (`"call_deadline_millis"`, wire code `5_u8`).
    CallDeadlineMillis,
    /// Optional OS user-presence access-control requirement key (`"require_user_presence_for_sensitive_access"`, wire code `6_u8`).
    RequireUserPresenceForSensitiveAccess,
}

/// Closed JSON value type kind reported on field type mismatch refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsJsonTypeKind {
    /// JSON object (`"object"`, wire code `1_u8`).
    Object,
    /// JSON string (`"string"`, wire code `2_u8`).
    String,
    /// JSON non-negative integer (`"unsigned_integer"`, wire code `3_u8`).
    UnsignedInteger,
    /// JSON boolean (`"boolean"`, wire code `4_u8`).
    Boolean,
}

/// Constructor parameters for [`MacosKeychainSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosKeychainSettingsConstructorParams {
    /// Admitted settings schema version.
    pub schema_version: MacosKeychainSettingsSchemaVersion,
    /// Visible-ASCII (`0x21..=0x7E`) macOS Keychain service namespace (`1..=128` bytes).
    pub keystore_namespace: String,
    /// Local-only macOS Keychain accessibility policy.
    pub keychain_accessibility: MacosKeychainAccessibilityPolicy,
    /// Bounded holder principal cardinality ceiling (`1..=64`).
    pub max_authorized_principals: usize,
    /// Bounded per-call Keychain deadline in milliseconds (`100..=30_000`).
    pub call_deadline_millis: u64,
    /// Whether sensitive Keychain reads and mutations require OS user-presence access control.
    pub require_user_presence_for_sensitive_access: bool,
}

/// Validated holder-scoped macOS Keychain settings admitted from untrusted JSON or [`MacosKeychainSettings::try_new`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-VALUE-DEFAULTS-AND-TRY-NEW, BRANCH-SETTINGS-TRY-NEW-VALID
/// // Contract: admit_macos_keychain_settings_bytes admits a minimal versioned JSON object using fail-closed defaults.
/// // Arrange: raw JSON bytes specifying only {"schema_version":"v1"}.
/// // Act: invoke admit_macos_keychain_settings_bytes.
/// // Assert: returns Ok with MacosKeychain member identifier and exact fail-closed defaults.
/// use adapter_credential_store_macos_keychain::settings::{
///     AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams,
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
///     DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS, MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
///     MacosKeychainAccessibilityPolicy, MacosKeychainSettingsError,
///     MacosKeychainSettingsSchemaVersion, admit_macos_keychain_settings_bytes,
/// };
///
/// // Arrange
/// let payload = br#"{"schema_version":"v1"}"#;
///
/// // Act
/// let settings = admit_macos_keychain_settings_bytes(
///     &AdmitMacosKeychainSettingsBytesDeps {},
///     AdmitMacosKeychainSettingsBytesParams {},
///     payload,
/// )?;
///
/// // Assert
/// assert_eq!(settings.member_identifier(), MACOS_KEYCHAIN_MEMBER_IDENTIFIER);
/// assert_eq!(settings.schema_version(), MacosKeychainSettingsSchemaVersion::V1);
/// assert_eq!(settings.keystore_namespace(), DEFAULT_KEYSTORE_NAMESPACE);
/// assert_eq!(
///     settings.keychain_accessibility(),
///     MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly
/// );
/// assert_eq!(settings.max_authorized_principals(), DEFAULT_MAX_AUTHORIZED_PRINCIPALS);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(
///     settings.require_user_presence_for_sensitive_access(),
///     DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS
/// );
/// Ok::<(), MacosKeychainSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosKeychainSettings {
    pub(super) schema_version: MacosKeychainSettingsSchemaVersion,
    pub(super) keystore_namespace: String,
    pub(super) keychain_accessibility: MacosKeychainAccessibilityPolicy,
    pub(super) max_authorized_principals: usize,
    pub(super) call_deadline_millis: u64,
    pub(super) require_user_presence_for_sensitive_access: bool,
}

/// Two-arm return type for macOS Keychain settings admission and [`MacosKeychainSettings::try_new`].
pub type AdmitMacosKeychainSettingsReturn =
    Result<MacosKeychainSettings, MacosKeychainSettingsError>;

/// Fieldless dependency bundle for [`super::admit_macos_keychain_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosKeychainSettingsBytesDeps {}

/// Fieldless parameter bundle for [`super::admit_macos_keychain_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosKeychainSettingsBytesParams {}

/// Function-pointer signature for [`super::admit_macos_keychain_settings_bytes`].
pub type AdmitMacosKeychainSettingsBytesFn = fn(
    &AdmitMacosKeychainSettingsBytesDeps,
    AdmitMacosKeychainSettingsBytesParams,
    &[u8],
) -> AdmitMacosKeychainSettingsReturn;

/// Fieldless dependency bundle for [`super::admit_macos_keychain_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosKeychainSettingsDeps {}

/// Fieldless parameter bundle for [`super::admit_macos_keychain_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosKeychainSettingsParams {}

/// Function-pointer signature for [`super::admit_macos_keychain_settings`].
pub type AdmitMacosKeychainSettingsFn = fn(
    &AdmitMacosKeychainSettingsDeps,
    AdmitMacosKeychainSettingsParams,
    serde_json::Value,
) -> AdmitMacosKeychainSettingsReturn;

/// Secret-free uniquely owned pre-fold configuration refusal for macOS Keychain settings admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacosKeychainSettingsError {
    /// Raw or structural JSON byte length exceeded `MAX_SETTINGS_JSON_BYTES`.
    SettingsDocumentExceedsMaximumBytes {
        /// Observed raw or structural byte length.
        actual_byte_length: usize,
        /// Inclusive maximum permitted byte length.
        max_byte_length: usize,
    },
    /// Raw bytes were not valid UTF-8 or valid JSON syntax.
    MalformedJsonDocument,
    /// JSON container nesting depth exceeded `MAX_SETTINGS_JSON_DEPTH`.
    JsonDepthExceedsMaximum {
        /// Inclusive maximum permitted container depth.
        max_depth: usize,
    },
    /// Total JSON value nodes visited exceeded `MAX_SETTINGS_JSON_NODES`.
    JsonNodeCountExceedsMaximum {
        /// Inclusive maximum permitted node count.
        max_nodes: usize,
    },
    /// Top-level JSON value was not a JSON object.
    ExpectedJsonObjectRoot,
    /// Root JSON object carried an unrecognized field name (key text is never echoed).
    UnknownSettingField {
        /// Byte length of the unrecognized key.
        field_byte_length: usize,
    },
    /// Required JSON setting field was absent.
    MissingRequiredField {
        /// Missing required field identifier.
        field: MacosKeychainSettingsField,
    },
    /// Recognized JSON setting field carried a value of the wrong JSON type.
    InvalidFieldType {
        /// Field identifier whose value type disagreed with the schema.
        field: MacosKeychainSettingsField,
        /// Expected JSON value type kind for `field`.
        expected_type: SettingsJsonTypeKind,
    },
    /// Schema-version string did not match any closed [`MacosKeychainSettingsSchemaVersion`] spelling.
    UnsupportedSchemaVersionName,
    /// Schema-version wire code did not match any closed [`MacosKeychainSettingsSchemaVersion`] code.
    UnsupportedSchemaVersionWireCode {
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Accessibility-policy string did not match any closed [`MacosKeychainAccessibilityPolicy`] spelling.
    UnsupportedKeychainAccessibilityName,
    /// Accessibility-policy wire code did not match any closed [`MacosKeychainAccessibilityPolicy`] code.
    UnsupportedKeychainAccessibilityWireCode {
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Settings-field string did not match any closed [`MacosKeychainSettingsField`] spelling.
    UnsupportedSettingsFieldName,
    /// Settings-field wire code did not match any closed [`MacosKeychainSettingsField`] code.
    UnsupportedSettingsFieldWireCode {
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Keychain service namespace was empty.
    EmptyKeystoreNamespace,
    /// Keychain service namespace exceeded `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES`.
    KeystoreNamespaceExceedsMaximum {
        /// Observed namespace byte length.
        actual_byte_length: usize,
        /// Inclusive maximum permitted namespace byte length.
        max_byte_length: usize,
    },
    /// Keychain service namespace contained a byte outside visible ASCII `0x21..=0x7E`.
    InvalidKeystoreNamespaceByte {
        /// Zero-based byte offset of the earliest offending byte.
        byte_offset: usize,
        /// Value of the earliest offending byte.
        offending_byte: u8,
    },
    /// Authorized holder principal ceiling fell below `MIN_HOLDER_SCOPE_PRINCIPALS`.
    MaxAuthorizedPrincipalsBelowMinimum {
        /// Observed principal ceiling.
        actual_count: usize,
        /// Inclusive minimum permitted principal ceiling.
        min_count: usize,
    },
    /// Authorized holder principal ceiling exceeded `MAX_HOLDER_SCOPE_PRINCIPALS`.
    MaxAuthorizedPrincipalsExceedsMaximum {
        /// Observed principal ceiling.
        actual_count: usize,
        /// Inclusive maximum permitted principal ceiling.
        max_count: usize,
    },
    /// Per-call deadline fell below `MIN_CALL_DEADLINE_MILLIS`.
    CallDeadlineMillisBelowMinimum {
        /// Observed deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted deadline in milliseconds.
        min_millis: u64,
    },
    /// Per-call deadline exceeded `MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineMillisExceedsMaximum {
        /// Observed deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive maximum permitted deadline in milliseconds.
        max_millis: u64,
    },
}
