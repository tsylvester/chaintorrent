//! Closed-set identifier implementations and `Display` / `Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    LinuxCallBoundsKey, LinuxCallBoundsKeyAdmissionReturn, LinuxOverridePathRejectionReason,
    LinuxOverridePathRejectionReasonAdmissionReturn, LinuxPlatformPathsSettingsDomain,
    LinuxPlatformPathsSettingsDomainAdmissionReturn, LinuxPlatformPathsSettingsError,
    LinuxSettingsTopLevelKey, LinuxSettingsTopLevelKeyAdmissionReturn,
};

impl LinuxPlatformPathsSettingsDomain {
    /// All closed settings-domain members in strictly ascending `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::SettingsDomain,
        Self::TopLevelKey,
        Self::CallBoundsKey,
        Self::OverridePathRejectionReason,
    ];

    /// Returns the canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettingsDomain => "settings_domain",
            Self::TopLevelKey => "top_level_key",
            Self::CallBoundsKey => "call_bounds_key",
            Self::OverridePathRejectionReason => "override_path_rejection_reason",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) for this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettingsDomain => 1_u8,
            Self::TopLevelKey => 2_u8,
            Self::CallBoundsKey => 3_u8,
            Self::OverridePathRejectionReason => 4_u8,
        }
    }

    /// Admits a boundary text spelling into [`LinuxPlatformPathsSettingsDomain`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> LinuxPlatformPathsSettingsDomainAdmissionReturn {
        match name {
            "settings_domain" => Ok(Self::SettingsDomain),
            "top_level_key" => Ok(Self::TopLevelKey),
            "call_bounds_key" => Ok(Self::CallBoundsKey),
            "override_path_rejection_reason" => Ok(Self::OverridePathRejectionReason),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: Self::SettingsDomain,
            }),
        }
    }

    /// Admits a boundary nonzero wire code into [`LinuxPlatformPathsSettingsDomain`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> LinuxPlatformPathsSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SettingsDomain),
            2_u8 => Ok(Self::TopLevelKey),
            3_u8 => Ok(Self::CallBoundsKey),
            4_u8 => Ok(Self::OverridePathRejectionReason),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: Self::SettingsDomain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for LinuxPlatformPathsSettingsDomain {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LinuxPlatformPathsSettingsDomain {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LinuxSettingsTopLevelKey {
    /// All closed top-level JSON key members in strictly ascending `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::SchemaVersion,
        Self::MaxPathBytes,
        Self::CallBounds,
        Self::StoreRootOverrides,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::MaxPathBytes => "max_path_bytes",
            Self::CallBounds => "call_bounds",
            Self::StoreRootOverrides => "store_root_overrides",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) for this top-level key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::MaxPathBytes => 2_u8,
            Self::CallBounds => 3_u8,
            Self::StoreRootOverrides => 4_u8,
        }
    }

    /// Admits a boundary JSON key name into [`LinuxSettingsTopLevelKey`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> LinuxSettingsTopLevelKeyAdmissionReturn {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "max_path_bytes" => Ok(Self::MaxPathBytes),
            "call_bounds" => Ok(Self::CallBounds),
            "store_root_overrides" => Ok(Self::StoreRootOverrides),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::TopLevelKey,
            }),
        }
    }

    /// Admits a boundary nonzero wire code into [`LinuxSettingsTopLevelKey`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> LinuxSettingsTopLevelKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::MaxPathBytes),
            3_u8 => Ok(Self::CallBounds),
            4_u8 => Ok(Self::StoreRootOverrides),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::TopLevelKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for LinuxSettingsTopLevelKey {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LinuxSettingsTopLevelKey {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LinuxCallBoundsKey {
    /// All closed `call_bounds` JSON key members in strictly ascending `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::DeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryableTransientFailures,
    ];

    /// Returns the canonical lowercase snake-case `call_bounds` JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeadlineMillis => "deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryableTransientFailures => "retryable_transient_failures",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) for this `call_bounds` key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeadlineMillis => 1_u8,
            Self::MaxRetryAttempts => 2_u8,
            Self::RetryBaseBackoffMillis => 3_u8,
            Self::RetryableTransientFailures => 4_u8,
        }
    }

    /// Admits a boundary `call_bounds` JSON key name into [`LinuxCallBoundsKey`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> LinuxCallBoundsKeyAdmissionReturn {
        match name {
            "deadline_millis" => Ok(Self::DeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retryable_transient_failures" => Ok(Self::RetryableTransientFailures),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::CallBoundsKey,
            }),
        }
    }

    /// Admits a boundary nonzero wire code into [`LinuxCallBoundsKey`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> LinuxCallBoundsKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::DeadlineMillis),
            2_u8 => Ok(Self::MaxRetryAttempts),
            3_u8 => Ok(Self::RetryBaseBackoffMillis),
            4_u8 => Ok(Self::RetryableTransientFailures),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::CallBoundsKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for LinuxCallBoundsKey {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LinuxCallBoundsKey {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl LinuxOverridePathRejectionReason {
    /// All closed override-path rejection reasons in strictly ascending `Ord` and `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::EmptyPath,
        Self::NotPosixAbsolute,
        Self::ContainsNulByte,
        Self::ContainsControlCharacter,
        Self::ContainsNonCanonicalSegment,
        Self::RootDirectoryForbidden,
        Self::ExceedsPathByteLimit,
    ];

    /// Returns the canonical lowercase snake-case spelling for this rejection reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyPath => "empty_path",
            Self::NotPosixAbsolute => "not_posix_absolute",
            Self::ContainsNulByte => "contains_nul_byte",
            Self::ContainsControlCharacter => "contains_control_character",
            Self::ContainsNonCanonicalSegment => "contains_non_canonical_segment",
            Self::RootDirectoryForbidden => "root_directory_forbidden",
            Self::ExceedsPathByteLimit => "exceeds_path_byte_limit",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=7_u8`) for this rejection reason.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyPath => 1_u8,
            Self::NotPosixAbsolute => 2_u8,
            Self::ContainsNulByte => 3_u8,
            Self::ContainsControlCharacter => 4_u8,
            Self::ContainsNonCanonicalSegment => 5_u8,
            Self::RootDirectoryForbidden => 6_u8,
            Self::ExceedsPathByteLimit => 7_u8,
        }
    }

    /// Admits a boundary text spelling into [`LinuxOverridePathRejectionReason`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> LinuxOverridePathRejectionReasonAdmissionReturn {
        match name {
            "empty_path" => Ok(Self::EmptyPath),
            "not_posix_absolute" => Ok(Self::NotPosixAbsolute),
            "contains_nul_byte" => Ok(Self::ContainsNulByte),
            "contains_control_character" => Ok(Self::ContainsControlCharacter),
            "contains_non_canonical_segment" => Ok(Self::ContainsNonCanonicalSegment),
            "root_directory_forbidden" => Ok(Self::RootDirectoryForbidden),
            "exceeds_path_byte_limit" => Ok(Self::ExceedsPathByteLimit),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownIdentifierName {
                domain: LinuxPlatformPathsSettingsDomain::OverridePathRejectionReason,
            }),
        }
    }

    /// Admits a boundary nonzero wire code into [`LinuxOverridePathRejectionReason`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> LinuxOverridePathRejectionReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::EmptyPath),
            2_u8 => Ok(Self::NotPosixAbsolute),
            3_u8 => Ok(Self::ContainsNulByte),
            4_u8 => Ok(Self::ContainsControlCharacter),
            5_u8 => Ok(Self::ContainsNonCanonicalSegment),
            6_u8 => Ok(Self::RootDirectoryForbidden),
            7_u8 => Ok(Self::ExceedsPathByteLimit),
            _ => Err(LinuxPlatformPathsSettingsError::UnknownWireCode {
                domain: LinuxPlatformPathsSettingsDomain::OverridePathRejectionReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for LinuxOverridePathRejectionReason {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LinuxOverridePathRejectionReason {
    type Error = LinuxPlatformPathsSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for LinuxPlatformPathsSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unrecognized identifier name in linux platform-paths settings domain {}",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in linux platform-paths settings domain {}",
                domain.name()
            ),
            Self::JsonDocumentBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => write!(
                f,
                "linux platform-paths settings JSON byte length {actual_bytes} exceeds limit {max_allowed}"
            ),
            Self::JsonDocumentDepthExceedsLimit { max_allowed } => write!(
                f,
                "linux platform-paths settings JSON nesting depth exceeds limit {max_allowed}"
            ),
            Self::JsonDocumentNodesExceedLimit { max_allowed } => write!(
                f,
                "linux platform-paths settings JSON value-node count exceeds limit {max_allowed}"
            ),
            Self::JsonObjectKeysExceedLimit {
                actual_keys,
                max_allowed,
            } => write!(
                f,
                "linux platform-paths settings JSON object key count {actual_keys} exceeds limit {max_allowed}"
            ),
            Self::JsonStringBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => write!(
                f,
                "linux platform-paths settings JSON string byte length {actual_bytes} exceeds limit {max_allowed}"
            ),
            Self::JsonArrayLengthExceedsLimit {
                actual_len,
                max_allowed,
            } => write!(
                f,
                "linux platform-paths settings JSON array length {actual_len} exceeds limit {max_allowed}"
            ),
            Self::InvalidJsonSyntax => {
                write!(
                    f,
                    "invalid UTF-8 or malformed JSON syntax in linux platform-paths settings"
                )
            }
            Self::RootDocumentMustBeObject => {
                write!(
                    f,
                    "linux platform-paths settings root JSON document must be an object"
                )
            }
            Self::UnknownTopLevelKey => {
                write!(
                    f,
                    "unrecognized top-level key in linux platform-paths settings document"
                )
            }
            Self::MissingSchemaVersion => {
                write!(
                    f,
                    "missing required schema_version in linux platform-paths settings document"
                )
            }
            Self::UnsupportedSchemaVersion {
                schema_version,
                supported_version,
            } => write!(
                f,
                "unsupported linux platform-paths settings schema_version {schema_version} (expected {supported_version})"
            ),
            Self::InvalidFieldType { key } => write!(
                f,
                "invalid JSON field type for linux platform-paths settings top-level key {}",
                key.name()
            ),
            Self::UnknownCallBoundsKey => {
                write!(
                    f,
                    "unrecognized key in linux platform-paths settings call_bounds object"
                )
            }
            Self::InvalidCallBoundsFieldType { key } => write!(
                f,
                "invalid JSON field type for linux platform-paths settings call_bounds key {}",
                key.name()
            ),
            Self::UnknownTransientFailureClassName => write!(
                f,
                "unrecognized transient failure class name in linux platform-paths settings call_bounds"
            ),
            Self::DuplicateTransientFailureClass { failure_class } => write!(
                f,
                "duplicate transient failure class {} in linux platform-paths settings call_bounds",
                failure_class.name()
            ),
            Self::UnknownStoreRootKey => write!(
                f,
                "unrecognized store-root key in linux platform-paths settings store_root_overrides"
            ),
            Self::InvalidStoreRootOverrideValueType { store_root } => write!(
                f,
                "store-root override value for {} must be a JSON string",
                store_root.name()
            ),
            Self::InvalidPathByteLimit(inner) => {
                write!(f, "invalid linux platform-paths path-byte ceiling: {inner}")
            }
            Self::InvalidCallBounds(inner) => {
                write!(f, "invalid linux platform-paths call bounds: {inner}")
            }
            Self::InvalidStoreRootOverridePath { store_root, reason } => write!(
                f,
                "invalid linux store-root override path for {}: {}",
                store_root.name(),
                reason.name()
            ),
            Self::CoincidingStoreRootOverrides {
                first_root,
                second_root,
            } => write!(
                f,
                "linux store-root overrides for {} and {} coincide at the same path",
                first_root.name(),
                second_root.name()
            ),
            Self::OverlappingStoreRootOverrides {
                ancestor_root,
                descendant_root,
            } => write!(
                f,
                "linux store-root override for {} nests inside ancestor store-root {}",
                descendant_root.name(),
                ancestor_root.name()
            ),
        }
    }
}

impl Error for LinuxPlatformPathsSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPathByteLimit(inner) | Self::InvalidCallBounds(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::JsonDocumentBytesExceedLimit { .. }
            | Self::JsonDocumentDepthExceedsLimit { .. }
            | Self::JsonDocumentNodesExceedLimit { .. }
            | Self::JsonObjectKeysExceedLimit { .. }
            | Self::JsonStringBytesExceedLimit { .. }
            | Self::JsonArrayLengthExceedsLimit { .. }
            | Self::InvalidJsonSyntax
            | Self::RootDocumentMustBeObject
            | Self::UnknownTopLevelKey
            | Self::MissingSchemaVersion
            | Self::UnsupportedSchemaVersion { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownCallBoundsKey
            | Self::InvalidCallBoundsFieldType { .. }
            | Self::UnknownTransientFailureClassName
            | Self::DuplicateTransientFailureClass { .. }
            | Self::UnknownStoreRootKey
            | Self::InvalidStoreRootOverrideValueType { .. }
            | Self::InvalidStoreRootOverridePath { .. }
            | Self::CoincidingStoreRootOverrides { .. }
            | Self::OverlappingStoreRootOverrides { .. } => None,
        }
    }
}
