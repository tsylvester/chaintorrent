//! Closed-set identifier methods (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`) and secret-free `Display`/`Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::{
    MacosCallBoundsKey, MacosCallBoundsKeyAdmissionReturn, MacosOverridePathRejectionReason,
    MacosOverridePathRejectionReasonAdmissionReturn, MacosPlatformPathsSettingsDomain,
    MacosPlatformPathsSettingsDomainAdmissionReturn, MacosPlatformPathsSettingsError,
    MacosSettingsTopLevelKey, MacosSettingsTopLevelKeyAdmissionReturn,
};

impl MacosPlatformPathsSettingsDomain {
    /// Every closed member of [`MacosPlatformPathsSettingsDomain`] in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::SettingsDomain,
        Self::TopLevelKey,
        Self::CallBoundsKey,
        Self::OverridePathRejectionReason,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettingsDomain => "settings_domain",
            Self::TopLevelKey => "top_level_key",
            Self::CallBoundsKey => "call_bounds_key",
            Self::OverridePathRejectionReason => "override_path_rejection_reason",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettingsDomain => 1_u8,
            Self::TopLevelKey => 2_u8,
            Self::CallBoundsKey => 3_u8,
            Self::OverridePathRejectionReason => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosPlatformPathsSettingsDomain`], failing closed on unrecognized text.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownIdentifierName`] under [`MacosPlatformPathsSettingsDomain::SettingsDomain`].
    pub fn try_from_name(name: &str) -> MacosPlatformPathsSettingsDomainAdmissionReturn {
        match name {
            "settings_domain" => Ok(Self::SettingsDomain),
            "top_level_key" => Ok(Self::TopLevelKey),
            "call_bounds_key" => Ok(Self::CallBoundsKey),
            "override_path_rejection_reason" => Ok(Self::OverridePathRejectionReason),
            _ => Err(MacosPlatformPathsSettingsError::UnknownIdentifierName {
                domain: Self::SettingsDomain,
            }),
        }
    }

    /// Admits a nonzero wire code (`1_u8..=4_u8`) into [`MacosPlatformPathsSettingsDomain`], failing closed on `0_u8` or out-of-range codes.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownWireCode`] under [`MacosPlatformPathsSettingsDomain::SettingsDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> MacosPlatformPathsSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SettingsDomain),
            2_u8 => Ok(Self::TopLevelKey),
            3_u8 => Ok(Self::CallBoundsKey),
            4_u8 => Ok(Self::OverridePathRejectionReason),
            _ => Err(MacosPlatformPathsSettingsError::UnknownWireCode {
                domain: Self::SettingsDomain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for MacosPlatformPathsSettingsDomain {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: &str) -> MacosPlatformPathsSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosPlatformPathsSettingsDomain {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: u8) -> MacosPlatformPathsSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosSettingsTopLevelKey {
    /// Every closed member of [`MacosSettingsTopLevelKey`] in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::SchemaVersion,
        Self::MaxPathBytes,
        Self::CallBounds,
        Self::StoreRootOverrides,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this top-level key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::MaxPathBytes => "max_path_bytes",
            Self::CallBounds => "call_bounds",
            Self::StoreRootOverrides => "store_root_overrides",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this top-level key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::MaxPathBytes => 2_u8,
            Self::CallBounds => 3_u8,
            Self::StoreRootOverrides => 4_u8,
        }
    }

    /// Admits a canonical top-level JSON key spelling into [`MacosSettingsTopLevelKey`], failing closed on unrecognized text.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownIdentifierName`] under [`MacosPlatformPathsSettingsDomain::TopLevelKey`].
    pub fn try_from_name(name: &str) -> MacosSettingsTopLevelKeyAdmissionReturn {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "max_path_bytes" => Ok(Self::MaxPathBytes),
            "call_bounds" => Ok(Self::CallBounds),
            "store_root_overrides" => Ok(Self::StoreRootOverrides),
            _ => Err(MacosPlatformPathsSettingsError::UnknownIdentifierName {
                domain: MacosPlatformPathsSettingsDomain::TopLevelKey,
            }),
        }
    }

    /// Admits a nonzero wire code (`1_u8..=4_u8`) into [`MacosSettingsTopLevelKey`], failing closed on `0_u8` or out-of-range codes.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownWireCode`] under [`MacosPlatformPathsSettingsDomain::TopLevelKey`].
    pub fn try_from_wire_code(wire_code: u8) -> MacosSettingsTopLevelKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::MaxPathBytes),
            3_u8 => Ok(Self::CallBounds),
            4_u8 => Ok(Self::StoreRootOverrides),
            _ => Err(MacosPlatformPathsSettingsError::UnknownWireCode {
                domain: MacosPlatformPathsSettingsDomain::TopLevelKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for MacosSettingsTopLevelKey {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: &str) -> MacosSettingsTopLevelKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosSettingsTopLevelKey {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: u8) -> MacosSettingsTopLevelKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosCallBoundsKey {
    /// Every closed member of [`MacosCallBoundsKey`] in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::DeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryableTransientFailures,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this `call_bounds` key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeadlineMillis => "deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryableTransientFailures => "retryable_transient_failures",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this `call_bounds` key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeadlineMillis => 1_u8,
            Self::MaxRetryAttempts => 2_u8,
            Self::RetryBaseBackoffMillis => 3_u8,
            Self::RetryableTransientFailures => 4_u8,
        }
    }

    /// Admits a canonical `call_bounds` JSON key spelling into [`MacosCallBoundsKey`], failing closed on unrecognized text.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownIdentifierName`] under [`MacosPlatformPathsSettingsDomain::CallBoundsKey`].
    pub fn try_from_name(name: &str) -> MacosCallBoundsKeyAdmissionReturn {
        match name {
            "deadline_millis" => Ok(Self::DeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retryable_transient_failures" => Ok(Self::RetryableTransientFailures),
            _ => Err(MacosPlatformPathsSettingsError::UnknownIdentifierName {
                domain: MacosPlatformPathsSettingsDomain::CallBoundsKey,
            }),
        }
    }

    /// Admits a nonzero wire code (`1_u8..=4_u8`) into [`MacosCallBoundsKey`], failing closed on `0_u8` or out-of-range codes.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownWireCode`] under [`MacosPlatformPathsSettingsDomain::CallBoundsKey`].
    pub fn try_from_wire_code(wire_code: u8) -> MacosCallBoundsKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::DeadlineMillis),
            2_u8 => Ok(Self::MaxRetryAttempts),
            3_u8 => Ok(Self::RetryBaseBackoffMillis),
            4_u8 => Ok(Self::RetryableTransientFailures),
            _ => Err(MacosPlatformPathsSettingsError::UnknownWireCode {
                domain: MacosPlatformPathsSettingsDomain::CallBoundsKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for MacosCallBoundsKey {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: &str) -> MacosCallBoundsKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosCallBoundsKey {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: u8) -> MacosCallBoundsKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosOverridePathRejectionReason {
    /// Every closed member of [`MacosOverridePathRejectionReason`] in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::EmptyPath,
        Self::NotPosixAbsolute,
        Self::ContainsNulByte,
        Self::ContainsControlCharacter,
        Self::ContainsNonCanonicalSegment,
        Self::RootDirectoryForbidden,
        Self::ExceedsPathByteLimit,
    ];

    /// Returns the canonical lowercase snake-case spelling of this override-path rejection reason.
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

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) of this override-path rejection reason.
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

    /// Admits a canonical rejection-reason spelling into [`MacosOverridePathRejectionReason`], failing closed on unrecognized text.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownIdentifierName`] under [`MacosPlatformPathsSettingsDomain::OverridePathRejectionReason`].
    pub fn try_from_name(name: &str) -> MacosOverridePathRejectionReasonAdmissionReturn {
        match name {
            "empty_path" => Ok(Self::EmptyPath),
            "not_posix_absolute" => Ok(Self::NotPosixAbsolute),
            "contains_nul_byte" => Ok(Self::ContainsNulByte),
            "contains_control_character" => Ok(Self::ContainsControlCharacter),
            "contains_non_canonical_segment" => Ok(Self::ContainsNonCanonicalSegment),
            "root_directory_forbidden" => Ok(Self::RootDirectoryForbidden),
            "exceeds_path_byte_limit" => Ok(Self::ExceedsPathByteLimit),
            _ => Err(MacosPlatformPathsSettingsError::UnknownIdentifierName {
                domain: MacosPlatformPathsSettingsDomain::OverridePathRejectionReason,
            }),
        }
    }

    /// Admits a nonzero wire code (`1_u8..=7_u8`) into [`MacosOverridePathRejectionReason`], failing closed on `0_u8` or out-of-range codes.
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::UnknownWireCode`] under [`MacosPlatformPathsSettingsDomain::OverridePathRejectionReason`].
    pub fn try_from_wire_code(wire_code: u8) -> MacosOverridePathRejectionReasonAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::EmptyPath),
            2_u8 => Ok(Self::NotPosixAbsolute),
            3_u8 => Ok(Self::ContainsNulByte),
            4_u8 => Ok(Self::ContainsControlCharacter),
            5_u8 => Ok(Self::ContainsNonCanonicalSegment),
            6_u8 => Ok(Self::RootDirectoryForbidden),
            7_u8 => Ok(Self::ExceedsPathByteLimit),
            _ => Err(MacosPlatformPathsSettingsError::UnknownWireCode {
                domain: MacosPlatformPathsSettingsDomain::OverridePathRejectionReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for MacosOverridePathRejectionReason {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: &str) -> MacosOverridePathRejectionReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosOverridePathRejectionReason {
    type Error = MacosPlatformPathsSettingsError;

    fn try_from(value: u8) -> MacosOverridePathRejectionReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Display for MacosPlatformPathsSettingsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    formatter,
                    "unknown macOS platform-paths settings identifier name in domain `{}`",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    formatter,
                    "unknown macOS platform-paths settings wire code {wire_code} in domain `{}`",
                    domain.name()
                )
            }
            Self::JsonDocumentBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "macOS settings JSON payload byte length {actual_bytes} exceeds limit {max_allowed}"
                )
            }
            Self::JsonDocumentDepthExceedsLimit { max_allowed } => {
                write!(
                    formatter,
                    "macOS settings JSON nesting depth exceeds limit {max_allowed}"
                )
            }
            Self::JsonDocumentNodesExceedLimit { max_allowed } => {
                write!(
                    formatter,
                    "macOS settings JSON node count exceeds limit {max_allowed}"
                )
            }
            Self::JsonObjectKeysExceedLimit {
                actual_keys,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "macOS settings JSON object key count {actual_keys} exceeds limit {max_allowed}"
                )
            }
            Self::JsonStringBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "macOS settings JSON string byte length {actual_bytes} exceeds limit {max_allowed}"
                )
            }
            Self::JsonArrayLengthExceedsLimit {
                actual_len,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "macOS settings JSON array length {actual_len} exceeds limit {max_allowed}"
                )
            }
            Self::InvalidJsonSyntax => {
                write!(
                    formatter,
                    "macOS platform-paths settings payload is not valid UTF-8 JSON"
                )
            }
            Self::RootDocumentMustBeObject => {
                write!(
                    formatter,
                    "macOS platform-paths settings JSON root document must be an object"
                )
            }
            Self::UnknownTopLevelKey => {
                write!(
                    formatter,
                    "macOS platform-paths settings JSON document contains an unrecognized top-level key"
                )
            }
            Self::MissingSchemaVersion => {
                write!(
                    formatter,
                    "macOS platform-paths settings JSON document is missing required key `schema_version`"
                )
            }
            Self::UnsupportedSchemaVersion {
                schema_version,
                supported_version,
            } => {
                write!(
                    formatter,
                    "unsupported macOS platform-paths settings schema_version {schema_version}; expected {supported_version}"
                )
            }
            Self::InvalidFieldType { key } => {
                write!(
                    formatter,
                    "invalid JSON value type for macOS platform-paths settings key `{}`",
                    key.name()
                )
            }
            Self::UnknownCallBoundsKey => {
                write!(
                    formatter,
                    "macOS platform-paths settings `call_bounds` object contains an unrecognized key"
                )
            }
            Self::InvalidCallBoundsFieldType { key } => {
                write!(
                    formatter,
                    "invalid JSON value type for macOS platform-paths settings `call_bounds.{}`",
                    key.name()
                )
            }
            Self::UnknownTransientFailureClassName => {
                write!(
                    formatter,
                    "macOS platform-paths settings `retryable_transient_failures` contains an unrecognized failure class"
                )
            }
            Self::DuplicateTransientFailureClass { failure_class } => {
                write!(
                    formatter,
                    "macOS platform-paths settings `retryable_transient_failures` duplicates `{}`",
                    failure_class.name()
                )
            }
            Self::UnknownStoreRootKey => {
                write!(
                    formatter,
                    "macOS platform-paths settings `store_root_overrides` object contains an unrecognized store root key"
                )
            }
            Self::InvalidStoreRootOverrideValueType { store_root } => {
                write!(
                    formatter,
                    "invalid JSON value type for macOS platform-paths settings `store_root_overrides.{}`",
                    store_root.name()
                )
            }
            Self::InvalidPathByteLimit(inner) => {
                write!(
                    formatter,
                    "invalid macOS platform-paths settings path-byte ceiling: {inner}"
                )
            }
            Self::InvalidCallBounds(inner) => {
                write!(
                    formatter,
                    "invalid macOS platform-paths settings call bounds: {inner}"
                )
            }
            Self::InvalidStoreRootOverridePath { store_root, reason } => {
                write!(
                    formatter,
                    "invalid macOS store-root override path for `{}`: `{}`",
                    store_root.name(),
                    reason.name()
                )
            }
            Self::CoincidingStoreRootOverrides {
                first_root,
                second_root,
            } => {
                write!(
                    formatter,
                    "macOS store-root overrides for `{}` and `{}` coincide",
                    first_root.name(),
                    second_root.name()
                )
            }
            Self::OverlappingStoreRootOverrides {
                ancestor_root,
                descendant_root,
            } => {
                write!(
                    formatter,
                    "macOS store-root override `{}` is a strict ancestor of `{}`",
                    ancestor_root.name(),
                    descendant_root.name()
                )
            }
        }
    }
}

impl Error for MacosPlatformPathsSettingsError {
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
