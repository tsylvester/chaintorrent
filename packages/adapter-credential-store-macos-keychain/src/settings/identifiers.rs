//! Closed-set identifier methods and secret-free `Display`/`Error` formatting for [`super`].

use std::fmt;

use super::{
    MacosKeychainAccessibilityPolicy, MacosKeychainSettingsError, MacosKeychainSettingsField,
    MacosKeychainSettingsSchemaVersion, SettingsJsonTypeKind,
};

impl MacosKeychainSettingsSchemaVersion {
    /// All closed schema-version variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling for this schema version.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero wire code for this schema version (`1_u8`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Parses a canonical schema-version spelling fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError> {
        match name {
            "v1" => Ok(Self::V1),
            _ => Err(MacosKeychainSettingsError::UnsupportedSchemaVersionName),
        }
    }

    /// Parses a nonzero schema-version wire code fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError> {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(MacosKeychainSettingsError::UnsupportedSchemaVersionWireCode { wire_code }),
        }
    }
}

impl MacosKeychainAccessibilityPolicy {
    /// All closed `ThisDeviceOnly` accessibility policies in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::WhenUnlockedThisDeviceOnly,
        Self::AfterFirstUnlockThisDeviceOnly,
    ];

    /// Returns the canonical lowercase snake-case spelling for this accessibility policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::WhenUnlockedThisDeviceOnly => "when_unlocked_this_device_only",
            Self::AfterFirstUnlockThisDeviceOnly => "after_first_unlock_this_device_only",
        }
    }

    /// Returns the distinct nonzero wire code for this accessibility policy (`1_u8..=2_u8`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::WhenUnlockedThisDeviceOnly => 1_u8,
            Self::AfterFirstUnlockThisDeviceOnly => 2_u8,
        }
    }

    /// Parses a canonical accessibility-policy spelling fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError> {
        match name {
            "when_unlocked_this_device_only" => Ok(Self::WhenUnlockedThisDeviceOnly),
            "after_first_unlock_this_device_only" => Ok(Self::AfterFirstUnlockThisDeviceOnly),
            _ => Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName),
        }
    }

    /// Parses a nonzero accessibility-policy wire code fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError> {
        match wire_code {
            1_u8 => Ok(Self::WhenUnlockedThisDeviceOnly),
            2_u8 => Ok(Self::AfterFirstUnlockThisDeviceOnly),
            _ => Err(
                MacosKeychainSettingsError::UnsupportedKeychainAccessibilityWireCode { wire_code },
            ),
        }
    }

    /// Returns whether this policy permits locked-screen background daemon reads after first unlock.
    pub const fn permits_locked_background_daemon_read(self) -> bool {
        match self {
            Self::WhenUnlockedThisDeviceOnly => false,
            Self::AfterFirstUnlockThisDeviceOnly => true,
        }
    }
}

impl MacosKeychainSettingsField {
    /// All recognized JSON setting field identifiers in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::SchemaVersion,
        Self::KeystoreNamespace,
        Self::KeychainAccessibility,
        Self::MaxAuthorizedPrincipals,
        Self::CallDeadlineMillis,
        Self::RequireUserPresenceForSensitiveAccess,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling for this field.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::KeystoreNamespace => "keystore_namespace",
            Self::KeychainAccessibility => "keychain_accessibility",
            Self::MaxAuthorizedPrincipals => "max_authorized_principals",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RequireUserPresenceForSensitiveAccess => {
                "require_user_presence_for_sensitive_access"
            }
        }
    }

    /// Returns the distinct nonzero wire code for this setting field (`1_u8..=6_u8`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::KeystoreNamespace => 2_u8,
            Self::KeychainAccessibility => 3_u8,
            Self::MaxAuthorizedPrincipals => 4_u8,
            Self::CallDeadlineMillis => 5_u8,
            Self::RequireUserPresenceForSensitiveAccess => 6_u8,
        }
    }

    /// Parses a canonical JSON setting key spelling fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError> {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "keystore_namespace" => Ok(Self::KeystoreNamespace),
            "keychain_accessibility" => Ok(Self::KeychainAccessibility),
            "max_authorized_principals" => Ok(Self::MaxAuthorizedPrincipals),
            "call_deadline_millis" => Ok(Self::CallDeadlineMillis),
            "require_user_presence_for_sensitive_access" => {
                Ok(Self::RequireUserPresenceForSensitiveAccess)
            }
            _ => Err(MacosKeychainSettingsError::UnsupportedSettingsFieldName),
        }
    }

    /// Parses a nonzero setting-field wire code fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError> {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::KeystoreNamespace),
            3_u8 => Ok(Self::KeychainAccessibility),
            4_u8 => Ok(Self::MaxAuthorizedPrincipals),
            5_u8 => Ok(Self::CallDeadlineMillis),
            6_u8 => Ok(Self::RequireUserPresenceForSensitiveAccess),
            _ => Err(MacosKeychainSettingsError::UnsupportedSettingsFieldWireCode { wire_code }),
        }
    }
}

impl SettingsJsonTypeKind {
    /// All JSON value type kinds in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Object,
        Self::String,
        Self::UnsignedInteger,
        Self::Boolean,
    ];

    /// Returns the canonical lowercase snake-case spelling for this JSON value type kind.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::UnsignedInteger => "unsigned_integer",
            Self::Boolean => "boolean",
        }
    }

    /// Returns the distinct nonzero wire code for this JSON value type kind (`1_u8..=4_u8`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Object => 1_u8,
            Self::String => 2_u8,
            Self::UnsignedInteger => 3_u8,
            Self::Boolean => 4_u8,
        }
    }
}

impl fmt::Display for MacosKeychainSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::SettingsDocumentExceedsMaximumBytes {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "macOS Keychain settings document byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::MalformedJsonDocument => {
                write!(
                    f,
                    "macOS Keychain settings document is not valid UTF-8 JSON"
                )
            }
            Self::JsonDepthExceedsMaximum { max_depth } => write!(
                f,
                "macOS Keychain settings JSON container depth exceeds maximum {max_depth}"
            ),
            Self::JsonNodeCountExceedsMaximum { max_nodes } => write!(
                f,
                "macOS Keychain settings JSON node count exceeds maximum {max_nodes}"
            ),
            Self::ExpectedJsonObjectRoot => {
                write!(f, "macOS Keychain settings JSON root must be an object")
            }
            Self::UnknownSettingField { field_byte_length } => write!(
                f,
                "macOS Keychain settings object contains unrecognized field of {field_byte_length} bytes"
            ),
            Self::MissingRequiredField { field } => write!(
                f,
                "macOS Keychain settings object is missing required field `{}`",
                field.name()
            ),
            Self::InvalidFieldType {
                field,
                expected_type,
            } => write!(
                f,
                "macOS Keychain settings field `{}` must have JSON type `{}`",
                field.name(),
                expected_type.name()
            ),
            Self::UnsupportedSchemaVersionName => {
                write!(f, "unsupported macOS Keychain settings schema_version name")
            }
            Self::UnsupportedSchemaVersionWireCode { wire_code } => write!(
                f,
                "unsupported macOS Keychain settings schema_version wire code {wire_code}"
            ),
            Self::UnsupportedKeychainAccessibilityName => write!(
                f,
                "unsupported macOS Keychain keychain_accessibility policy name"
            ),
            Self::UnsupportedKeychainAccessibilityWireCode { wire_code } => write!(
                f,
                "unsupported macOS Keychain keychain_accessibility wire code {wire_code}"
            ),
            Self::UnsupportedSettingsFieldName => {
                write!(f, "unsupported macOS Keychain settings field name")
            }
            Self::UnsupportedSettingsFieldWireCode { wire_code } => write!(
                f,
                "unsupported macOS Keychain settings field wire code {wire_code}"
            ),
            Self::EmptyKeystoreNamespace => {
                write!(f, "macOS Keychain keystore_namespace must not be empty")
            }
            Self::KeystoreNamespaceExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "macOS Keychain keystore_namespace byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidKeystoreNamespaceByte {
                byte_offset,
                offending_byte,
            } => write!(
                f,
                "macOS Keychain keystore_namespace contains invalid byte 0x{offending_byte:02X} at offset {byte_offset}"
            ),
            Self::MaxAuthorizedPrincipalsBelowMinimum {
                actual_count,
                min_count,
            } => write!(
                f,
                "macOS Keychain max_authorized_principals {actual_count} is below minimum {min_count}"
            ),
            Self::MaxAuthorizedPrincipalsExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "macOS Keychain max_authorized_principals {actual_count} exceeds maximum {max_count}"
            ),
            Self::CallDeadlineMillisBelowMinimum {
                actual_millis,
                min_millis,
            } => write!(
                f,
                "macOS Keychain call_deadline_millis {actual_millis} is below minimum {min_millis}"
            ),
            Self::CallDeadlineMillisExceedsMaximum {
                actual_millis,
                max_millis,
            } => write!(
                f,
                "macOS Keychain call_deadline_millis {actual_millis} exceeds maximum {max_millis}"
            ),
        }
    }
}

impl std::error::Error for MacosKeychainSettingsError {}
