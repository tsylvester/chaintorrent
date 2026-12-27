//! Secret-free `Display` and `std::error::Error` implementation for [`BaseSettingsRefusal`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::BaseSettingsRefusal;

impl Display for BaseSettingsRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAdmissionCeiling {
                actual,
                max_allowed,
            } => write!(
                f,
                "invalid Base settings admission ceiling {actual}; expected 1..={max_allowed}"
            ),
            Self::DocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "Base settings JSON document length {actual_bytes} bytes exceeds maximum {max_bytes}"
            ),
            Self::MalformedJsonSyntax => f.write_str("Base settings raw bytes are not valid JSON"),
            Self::JsonDepthExceedsMaximum { max_depth } => write!(
                f,
                "Base settings JSON nesting depth exceeds maximum {max_depth}"
            ),
            Self::JsonObjectKeysExceedMaximum {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "Base settings JSON object key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::JsonStringExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "Base settings JSON string length {actual_bytes} bytes exceeds maximum {max_bytes}"
            ),
            Self::ExpectedJsonObjectRoot => {
                f.write_str("Base settings JSON root must be a JSON object")
            }
            Self::MissingRequiredSetting { key } => write!(
                f,
                "Base settings JSON is missing required key '{}'",
                key.name()
            ),
            Self::UnknownSettingKey => {
                f.write_str("Base settings JSON contains an unrecognized configuration key")
            }
            Self::InvalidFieldType { key } => write!(
                f,
                "Base settings key '{}' has an incompatible JSON value type",
                key.name()
            ),
            Self::UnknownIdentifierName { domain } => write!(
                f,
                "unrecognized closed identifier spelling for Base settings domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for Base settings domain '{}'",
                domain.name()
            ),
            Self::UnsupportedSchemaVersion => {
                f.write_str("unsupported Base settings schema_version; expected 'v1'")
            }
            Self::InvalidEndpointUrl { role, byte_length } => write!(
                f,
                "invalid {} endpoint URL (length {byte_length} bytes)",
                role.name()
            ),
            Self::NonHttpsEndpointScheme { role } => write!(
                f,
                "{} endpoint URL must use the mandatory 'https://' scheme",
                role.name()
            ),
            Self::EndpointUrlContainsForbiddenChars { role } => write!(
                f,
                "{} endpoint URL contains forbidden characters (credentials, query, fragment, whitespace, or non-ASCII)",
                role.name()
            ),
            Self::EndpointRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "endpoint role mismatch: expected '{}', got '{}'",
                expected_role.name(),
                actual_role.name()
            ),
            Self::EndpointListLengthOutOfBounds {
                role,
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "{} endpoint count {actual_count} is outside allowed range {min_count}..={max_count}",
                role.name()
            ),
            Self::DuplicateEndpointUrl { role } => {
                write!(f, "{} endpoint list contains a duplicate URL", role.name())
            }
            Self::InvalidTlsProfile(inner) => {
                write!(f, "invalid XA-11@v2 Base TLS profile: {inner}")
            }
            Self::InvalidChainId(inner) => {
                write!(f, "invalid Base CAIP-2 eip155 chain_id: {inner}")
            }
            Self::InvalidContractAddressHex { key, byte_length } => write!(
                f,
                "invalid 20-byte 0x-prefixed hex contract address for '{}' (length {byte_length})",
                key.name()
            ),
            Self::InvalidPrincipalAddress(inner) => {
                write!(f, "invalid 20-byte Base contract principal: {inner}")
            }
            Self::InvalidContractPair(inner) => {
                write!(f, "invalid distinct Base contract pair: {inner}")
            }
            Self::DisallowedBasePricingPolicy => f.write_str(
                "disallowed Stage-1 Base pricing_policy_set; expected zero-price public or dogfood policy",
            ),
            Self::NumericBoundBelowMinimum {
                field,
                actual,
                min_allowed,
            } => write!(
                f,
                "Base setting '{}' value {actual} is below minimum {min_allowed}",
                field.name()
            ),
            Self::NumericBoundExceedsMaximum {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "Base setting '{}' value {actual} exceeds maximum {max_allowed}",
                field.name()
            ),
            Self::RetryBaseBackoffExceedsMaxBackoff {
                base_backoff_millis,
                max_backoff_millis,
            } => write!(
                f,
                "retry_base_backoff_millis ({base_backoff_millis}) exceeds retry_max_backoff_millis ({max_backoff_millis})"
            ),
            Self::RetryBaseBackoffExceedsCallDeadline {
                base_backoff_millis,
                call_deadline_millis,
            } => write!(
                f,
                "retry_base_backoff_millis ({base_backoff_millis}) exceeds call_deadline_millis ({call_deadline_millis})"
            ),
            Self::PriorityFeeExceedsMaxFee {
                max_priority_fee_per_gas_wei,
                max_fee_per_gas_wei,
            } => write!(
                f,
                "max_priority_fee_per_gas_wei ({max_priority_fee_per_gas_wei}) exceeds max_fee_per_gas_wei ({max_fee_per_gas_wei})"
            ),
        }
    }
}

impl Error for BaseSettingsRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidTlsProfile(inner) => Some(inner),
            Self::InvalidChainId(inner) => Some(inner),
            Self::InvalidPrincipalAddress(inner) => Some(inner),
            Self::InvalidContractPair(inner) => Some(inner),
            Self::InvalidAdmissionCeiling { .. }
            | Self::DocumentExceedsMaxBytes { .. }
            | Self::MalformedJsonSyntax
            | Self::JsonDepthExceedsMaximum { .. }
            | Self::JsonObjectKeysExceedMaximum { .. }
            | Self::JsonStringExceedsMaximum { .. }
            | Self::ExpectedJsonObjectRoot
            | Self::MissingRequiredSetting { .. }
            | Self::UnknownSettingKey
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedSchemaVersion
            | Self::InvalidEndpointUrl { .. }
            | Self::NonHttpsEndpointScheme { .. }
            | Self::EndpointUrlContainsForbiddenChars { .. }
            | Self::EndpointRoleMismatch { .. }
            | Self::EndpointListLengthOutOfBounds { .. }
            | Self::DuplicateEndpointUrl { .. }
            | Self::InvalidContractAddressHex { .. }
            | Self::DisallowedBasePricingPolicy
            | Self::NumericBoundBelowMinimum { .. }
            | Self::NumericBoundExceedsMaximum { .. }
            | Self::RetryBaseBackoffExceedsMaxBackoff { .. }
            | Self::RetryBaseBackoffExceedsCallDeadline { .. }
            | Self::PriorityFeeExceedsMaxFee { .. } => None,
        }
    }
}
