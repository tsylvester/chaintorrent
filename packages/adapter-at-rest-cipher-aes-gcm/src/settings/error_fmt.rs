//! Secret-free `Display` and `std::error::Error` implementations for [`super::Aes256GcmAtRestSettingsError`].

use std::error::Error;
use std::fmt;

use super::interface::Aes256GcmAtRestSettingsError;

impl fmt::Display for Aes256GcmAtRestSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSchemaVersionName { unrecognized_name } => write!(
                formatter,
                "unrecognized AES-256-GCM at-rest settings schema version name '{unrecognized_name}'"
            ),
            Self::UnsupportedSchemaVersionNumber { version_number } => write!(
                formatter,
                "unsupported AES-256-GCM at-rest settings schema version number {version_number}"
            ),
            Self::UnknownFieldName { unrecognized_name } => write!(
                formatter,
                "unrecognized AES-256-GCM at-rest settings field name '{unrecognized_name}'"
            ),
            Self::UnknownJsonTypeName { unrecognized_name } => write!(
                formatter,
                "unrecognized AES-256-GCM at-rest settings JSON type name '{unrecognized_name}'"
            ),
            Self::RootNotJsonObject => write!(
                formatter,
                "AES-256-GCM at-rest settings root document must be a JSON object"
            ),
            Self::TooManySettingKeys {
                actual_keys,
                max_keys,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings object has {actual_keys} keys, exceeding maximum {max_keys}"
            ),
            Self::IdentifierTextExceedsMaximum {
                field: Some(field),
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings field '{}' identifier text length {actual_bytes} bytes exceeds maximum {max_bytes}",
                field.name()
            ),
            Self::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings identifier text length {actual_bytes} bytes exceeds maximum {max_bytes}"
            ),
            Self::UnknownSettingKey { unrecognized_key } => write!(
                formatter,
                "unrecognized AES-256-GCM at-rest settings key '{unrecognized_key}'"
            ),
            Self::MissingRequiredField { field } => write!(
                formatter,
                "missing required AES-256-GCM at-rest settings field '{}'",
                field.name()
            ),
            Self::WrongFieldType {
                field,
                expected_type,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings field '{}' must have JSON type '{}'",
                field.name(),
                expected_type.name()
            ),
            Self::ArrayLengthExceedsMaximum {
                field,
                actual_len,
                max_len,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings array '{}' has {actual_len} entries, exceeding maximum {max_len}",
                field.name()
            ),
            Self::DuplicatePurpose { purpose } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'allowed_purposes' repeats custody purpose '{}'",
                purpose.name()
            ),
            Self::DuplicateDeviceRole { role } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'allowed_device_roles' repeats device role '{}'",
                role.name()
            ),
            Self::DuplicateOperation { operation } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'allowed_operations' repeats operation '{}'",
                operation.name()
            ),
            Self::DeclarationIdentifierRefusal { field, source } => write!(
                formatter,
                "AES-256-GCM at-rest settings field '{}' declaration identifier refused: {source}",
                field.name()
            ),
            Self::EmptyAllowedPurposes => write!(
                formatter,
                "AES-256-GCM at-rest settings 'allowed_purposes' must not be empty"
            ),
            Self::EmptyAllowedOperations => write!(
                formatter,
                "AES-256-GCM at-rest settings 'allowed_operations' must not be empty"
            ),
            Self::MissingDeviceRoleForPurpose { purpose } => write!(
                formatter,
                "AES-256-GCM at-rest settings purpose '{}' requires a compatible device role in 'allowed_device_roles'",
                purpose.name()
            ),
            Self::UnusedDeviceRoleForPurposes { role } => write!(
                formatter,
                "AES-256-GCM at-rest settings device role '{}' is unused by every admitted custody purpose",
                role.name()
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'call_deadline_millis' value {actual_millis} ms lies outside {min_millis}..={max_millis} ms"
            ),
            Self::MaxPlaintextBytesOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'max_plaintext_bytes' value {actual_bytes} lies outside {min_bytes}..={max_bytes} bytes"
            ),
            Self::ManagedKeySlotsOutOfBounds {
                actual_slots,
                min_slots,
                max_slots,
            } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'max_managed_key_slots' value {actual_slots} lies outside {min_slots}..={max_slots}"
            ),
            Self::ManagedKeySlotsForbiddenForPairwiseOnlyScope { configured_slots } => write!(
                formatter,
                "AES-256-GCM at-rest settings 'max_managed_key_slots' value {configured_slots} must be 0 when only 'pairwise_reader_sync' is admitted"
            ),
        }
    }
}

impl Error for Aes256GcmAtRestSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationIdentifierRefusal { source, .. } => Some(source),
            Self::UnknownSchemaVersionName { .. }
            | Self::UnsupportedSchemaVersionNumber { .. }
            | Self::UnknownFieldName { .. }
            | Self::UnknownJsonTypeName { .. }
            | Self::RootNotJsonObject
            | Self::TooManySettingKeys { .. }
            | Self::IdentifierTextExceedsMaximum { .. }
            | Self::UnknownSettingKey { .. }
            | Self::MissingRequiredField { .. }
            | Self::WrongFieldType { .. }
            | Self::ArrayLengthExceedsMaximum { .. }
            | Self::DuplicatePurpose { .. }
            | Self::DuplicateDeviceRole { .. }
            | Self::DuplicateOperation { .. }
            | Self::EmptyAllowedPurposes
            | Self::EmptyAllowedOperations
            | Self::MissingDeviceRoleForPurpose { .. }
            | Self::UnusedDeviceRoleForPurposes { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::MaxPlaintextBytesOutOfBounds { .. }
            | Self::ManagedKeySlotsOutOfBounds { .. }
            | Self::ManagedKeySlotsForbiddenForPairwiseOnlyScope { .. } => None,
        }
    }
}
