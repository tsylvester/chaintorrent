//! Closed-set identifier methods and secret-free `Display`/`Error` formatting for [`super`].

use std::fmt;

use super::interface::{
    DpapiEntropyScope, DpapiEntropyScopeAdmissionReturn, WindowsDpapiSettingsError,
    WindowsDpapiSettingsField, WindowsDpapiSettingsFieldAdmissionReturn,
};

impl DpapiEntropyScope {
    /// All [`DpapiEntropyScope`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::HolderNamespaceAndSlot,
        Self::HolderNamespaceSlotAndPrincipalProfile,
    ];

    /// Canonical lowercase snake-case spelling of this DPAPI entropy scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderNamespaceAndSlot => "holder_namespace_and_slot",
            Self::HolderNamespaceSlotAndPrincipalProfile => {
                "holder_namespace_slot_and_principal_profile"
            }
        }
    }

    /// Distinct nonzero wire discriminant (`1_u8..=2_u8`) of this DPAPI entropy scope.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderNamespaceAndSlot => 1_u8,
            Self::HolderNamespaceSlotAndPrincipalProfile => 2_u8,
        }
    }

    /// Admits an exact canonical lowercase snake-case [`DpapiEntropyScope`] spelling.
    pub fn try_from_name(raw_name: &str) -> DpapiEntropyScopeAdmissionReturn {
        match raw_name {
            "holder_namespace_and_slot" => Ok(Self::HolderNamespaceAndSlot),
            "holder_namespace_slot_and_principal_profile" => {
                Ok(Self::HolderNamespaceSlotAndPrincipalProfile)
            }
            _ => Err(WindowsDpapiSettingsError::UnknownEntropyScopeName),
        }
    }

    /// Admits a nonzero wire discriminant (`1_u8..=2_u8`) into [`DpapiEntropyScope`].
    pub const fn try_from_wire_code(raw_code: u8) -> DpapiEntropyScopeAdmissionReturn {
        match raw_code {
            1_u8 => Ok(Self::HolderNamespaceAndSlot),
            2_u8 => Ok(Self::HolderNamespaceSlotAndPrincipalProfile),
            wire_code => Err(WindowsDpapiSettingsError::UnknownEntropyScopeWireCode { wire_code }),
        }
    }
}

impl WindowsDpapiSettingsField {
    /// All [`WindowsDpapiSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 9] = [
        Self::SchemaVersion,
        Self::KeystoreNamespace,
        Self::EntropyScope,
        Self::EntropyLabel,
        Self::MaxAuthorizedPrincipals,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryMaxBackoffMillis,
    ];

    /// Canonical lowercase snake-case JSON key spelling of this settings field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::KeystoreNamespace => "keystore_namespace",
            Self::EntropyScope => "entropy_scope",
            Self::EntropyLabel => "entropy_label",
            Self::MaxAuthorizedPrincipals => "max_authorized_principals",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
        }
    }

    /// Distinct nonzero wire discriminant (`1_u8..=9_u8`) of this settings field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::KeystoreNamespace => 2_u8,
            Self::EntropyScope => 3_u8,
            Self::EntropyLabel => 4_u8,
            Self::MaxAuthorizedPrincipals => 5_u8,
            Self::CallDeadlineMillis => 6_u8,
            Self::MaxRetryAttempts => 7_u8,
            Self::RetryBaseBackoffMillis => 8_u8,
            Self::RetryMaxBackoffMillis => 9_u8,
        }
    }

    /// Admits an exact canonical lowercase snake-case [`WindowsDpapiSettingsField`] spelling.
    pub fn try_from_name(raw_name: &str) -> WindowsDpapiSettingsFieldAdmissionReturn {
        match raw_name {
            "schema_version" => Ok(Self::SchemaVersion),
            "keystore_namespace" => Ok(Self::KeystoreNamespace),
            "entropy_scope" => Ok(Self::EntropyScope),
            "entropy_label" => Ok(Self::EntropyLabel),
            "max_authorized_principals" => Ok(Self::MaxAuthorizedPrincipals),
            "call_deadline_millis" => Ok(Self::CallDeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retry_max_backoff_millis" => Ok(Self::RetryMaxBackoffMillis),
            _ => Err(WindowsDpapiSettingsError::UnknownSettingsFieldName),
        }
    }

    /// Admits a nonzero wire discriminant (`1_u8..=9_u8`) into [`WindowsDpapiSettingsField`].
    pub const fn try_from_wire_code(raw_code: u8) -> WindowsDpapiSettingsFieldAdmissionReturn {
        match raw_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::KeystoreNamespace),
            3_u8 => Ok(Self::EntropyScope),
            4_u8 => Ok(Self::EntropyLabel),
            5_u8 => Ok(Self::MaxAuthorizedPrincipals),
            6_u8 => Ok(Self::CallDeadlineMillis),
            7_u8 => Ok(Self::MaxRetryAttempts),
            8_u8 => Ok(Self::RetryBaseBackoffMillis),
            9_u8 => Ok(Self::RetryMaxBackoffMillis),
            wire_code => Err(WindowsDpapiSettingsError::UnknownSettingsFieldWireCode { wire_code }),
        }
    }
}

impl fmt::Display for WindowsDpapiSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InputBytesExceedMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "windows dpapi settings json byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::MalformedJsonDocument => {
                f.write_str("windows dpapi settings document is not valid utf-8 json")
            }
            Self::DuplicateSettingsField { field } => {
                write!(
                    f,
                    "windows dpapi settings field '{}' was repeated",
                    field.name()
                )
            }
            Self::JsonDepthExceedsMaximum { max_depth } => {
                write!(
                    f,
                    "windows dpapi settings json nesting depth exceeds maximum {max_depth}"
                )
            }
            Self::JsonNodeCountExceedsMaximum { max_nodes } => {
                write!(
                    f,
                    "windows dpapi settings json node count exceeds maximum {max_nodes}"
                )
            }
            Self::NonObjectSettingsDocument => {
                f.write_str("windows dpapi settings document root must be a json object")
            }
            Self::UnknownSettingsField => {
                f.write_str("windows dpapi settings document contains an unrecognized field")
            }
            Self::UnknownEntropyScopeName => {
                f.write_str("windows dpapi entropy_scope spelling is unrecognized")
            }
            Self::UnknownEntropyScopeWireCode { wire_code } => {
                write!(
                    f,
                    "windows dpapi entropy_scope wire code {wire_code} is unrecognized"
                )
            }
            Self::UnknownSettingsFieldName => {
                f.write_str("windows dpapi settings field spelling is unrecognized")
            }
            Self::UnknownSettingsFieldWireCode { wire_code } => {
                write!(
                    f,
                    "windows dpapi settings field wire code {wire_code} is unrecognized"
                )
            }
            Self::InvalidFieldType { field } => {
                write!(
                    f,
                    "windows dpapi settings field '{}' has an invalid json value type",
                    field.name()
                )
            }
            Self::UnsupportedSchemaVersion { actual, expected } => write!(
                f,
                "windows dpapi settings schema_version {actual} is unsupported; expected {expected}"
            ),
            Self::EmptyLabel { field } => {
                write!(
                    f,
                    "windows dpapi settings field '{}' must not be empty",
                    field.name()
                )
            }
            Self::LabelExceedsMaximum {
                field,
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "windows dpapi settings field '{}' byte length {actual_byte_length} exceeds maximum {max_byte_length}",
                field.name()
            ),
            Self::InvalidLabelByte {
                field,
                byte_offset,
                offending_byte,
            } => write!(
                f,
                "windows dpapi settings field '{}' contains non-visible-ascii byte 0x{offending_byte:02X} at offset {byte_offset}",
                field.name()
            ),
            Self::PrincipalLimitOutOfBounds { actual, min, max } => write!(
                f,
                "windows dpapi max_authorized_principals {actual} is outside {min}..={max}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "windows dpapi call_deadline_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryAttemptsOutOfBounds { actual, min, max } => {
                write!(
                    f,
                    "windows dpapi max_retry_attempts {actual} is outside {min}..={max}"
                )
            }
            Self::RetryBaseBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "windows dpapi retry_base_backoff_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryMaxBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "windows dpapi retry_max_backoff_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryBaseExceedsMaxBackoff {
                base_millis,
                max_millis,
            } => write!(
                f,
                "windows dpapi retry_base_backoff_millis {base_millis} exceeds retry_max_backoff_millis {max_millis}"
            ),
            Self::RetryMaxBackoffExceedsCallDeadline {
                max_backoff_millis,
                call_deadline_millis,
            } => write!(
                f,
                "windows dpapi retry_max_backoff_millis {max_backoff_millis} exceeds call_deadline_millis {call_deadline_millis}"
            ),
        }
    }
}

impl std::error::Error for WindowsDpapiSettingsError {}
