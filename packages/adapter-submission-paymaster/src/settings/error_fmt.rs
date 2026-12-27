//! Secret-free `Display` and `std::error::Error` implementations for [`PaymasterSettingsConfigurationRefusal`].

use std::error::Error;
use std::fmt;

use super::interface::PaymasterSettingsConfigurationRefusal;

impl fmt::Display for PaymasterSettingsConfigurationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyCommitment(err) => write!(f, "key commitment refusal: {err}"),
            Self::IntentAndVoucherForms(err) => {
                write!(f, "intent and voucher forms refusal: {err}")
            }
            Self::SubmissionDeclaration(err) => write!(f, "submission declaration refusal: {err}"),
            Self::EmptyDocument => f.write_str("paymaster settings document is empty"),
            Self::DocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "paymaster settings document size {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidJsonSyntax { byte_length } => write!(
                f,
                "paymaster settings document ({byte_length} bytes) contains invalid JSON syntax"
            ),
            Self::RootNotJsonObject => f.write_str("paymaster settings root must be a JSON object"),
            Self::UnknownSettingKey { unrecognized_key } => {
                write!(f, "unrecognized paymaster setting key '{unrecognized_key}'")
            }
            Self::MissingRequiredField { field } => {
                write!(f, "missing required paymaster setting '{}'", field.name())
            }
            Self::InvalidFieldType { field } => {
                write!(f, "invalid JSON field type for setting '{}'", field.name())
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::UnsupportedSchemaVersion {
                unrecognized_version,
            } => write!(
                f,
                "unsupported paymaster settings schema version '{unrecognized_version}'"
            ),
            Self::EndpointUrlLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "paymaster endpoint URL length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::EndpointUrlRequiresHttpsScheme => {
                f.write_str("paymaster endpoint URL must use lowercase https:// scheme")
            }
            Self::EndpointUrlContainsForbiddenComponent => f.write_str(
                "paymaster endpoint URL contains forbidden whitespace, control, userinfo, query, or fragment component",
            ),
            Self::EndpointUrlInvalidHost => {
                f.write_str("paymaster endpoint URL carries an invalid DNS or IPv6 host")
            }
            Self::EndpointUrlInvalidPort => {
                f.write_str("paymaster endpoint URL carries an invalid decimal port")
            }
            Self::EndpointUrlInvalidPath => {
                f.write_str("paymaster endpoint URL carries an invalid or traversal path")
            }
            Self::ZeroRttForbidden => {
                f.write_str("TLS 1.3 0-RTT early data is forbidden for paymaster submission")
            }
            Self::InvalidPinnedKeyCommitmentHex { byte_length } => write!(
                f,
                "pinned ML-DSA-87 key commitment hex ({byte_length} bytes) must be 128 lowercase hex characters"
            ),
            Self::EmptyAdmittedChainIds => {
                f.write_str("paymaster settings must admit at least one CAIP-2 chain identifier")
            }
            Self::AdmittedChainIdsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "admitted chain count {actual_count} exceeds maximum {max_count}"
            ),
            Self::MissingQuotaFormsForChainPq => f.write_str(
                "ChainPq admission requires at least one accepted QuotaAllowance form",
            ),
            Self::UnexpectedQuotaFormsWithoutChainPq => f.write_str(
                "accepted_quota_allowance_forms must be empty when ChainPq is not admitted",
            ),
            Self::EmptyAcceptedActions => {
                f.write_str("paymaster settings must admit at least one sponsorable action")
            }
            Self::AcceptedActionsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "accepted action count {actual_count} exceeds maximum {max_count}"
            ),
            Self::UnsponsorableActionRefused { action_kind } => write!(
                f,
                "action '{}' is excluded from free-path sponsorship",
                action_kind.name()
            ),
            Self::NonzeroPaidSponsorshipForbidden => {
                f.write_str("nonzero paid sponsorship is forbidden on the paymaster free path")
            }
            Self::InvalidReplayKeyingMode { actual_mode } => write!(
                f,
                "replay keying mode '{}' is invalid; expected 'intent_counter'",
                actual_mode.name()
            ),
            Self::CallPayloadBoundOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_call_payload_bytes {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::WireResponseBoundOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_wire_response_bytes {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::SponsorUnitsOutOfBounds {
                field,
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "setting '{}' value {actual_units} outside {min_units}..={max_units}",
                field.name()
            ),
            Self::IdentityWindowLimitBelowIntentLimit {
                intent_limit_units,
                identity_window_limit_units,
            } => write!(
                f,
                "per-identity window limit {identity_window_limit_units} below per-intent limit {intent_limit_units}"
            ),
            Self::GlobalWindowLimitBelowIdentityLimit {
                identity_window_limit_units,
                global_window_limit_units,
            } => write!(
                f,
                "global window limit {global_window_limit_units} below per-identity window limit {identity_window_limit_units}"
            ),
            Self::LiabilityWindowDurationOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "liability_window_seconds {actual_seconds} outside {min_seconds}..={max_seconds}"
            ),
            Self::MaxIntentsPerIdentityWindowOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_sponsored_intents_per_identity_window {actual_count} outside {min_count}..={max_count}"
            ),
            Self::LiabilityExposureOverflow {
                max_intents,
                max_units_per_intent,
            } => write!(
                f,
                "nominal identity exposure {max_intents} * {max_units_per_intent} overflows u64"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call_deadline_millis {actual_millis} outside {min_millis}..={max_millis}"
            ),
            Self::MaxRetryAttemptsOutOfBounds {
                actual_attempts,
                max_attempts,
            } => write!(
                f,
                "max_retry_attempts {actual_attempts} exceeds maximum {max_attempts}"
            ),
            Self::InitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "initial_backoff_millis {actual_millis} outside {min_millis}..={max_millis}"
            ),
            Self::MaxBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "max_backoff_millis {actual_millis} outside {min_millis}..={max_millis}"
            ),
            Self::MaxBackoffBelowInitialBackoff {
                initial_millis,
                max_millis,
            } => write!(
                f,
                "max_backoff_millis {max_millis} below initial_backoff_millis {initial_millis}"
            ),
            Self::MaxBackoffExceedsCallDeadline {
                max_backoff_millis,
                call_deadline_millis,
            } => write!(
                f,
                "max_backoff_millis {max_backoff_millis} exceeds call_deadline_millis {call_deadline_millis}"
            ),
        }
    }
}

impl Error for PaymasterSettingsConfigurationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::KeyCommitment(err) => Some(err),
            Self::IntentAndVoucherForms(err) => Some(err),
            Self::SubmissionDeclaration(err) => Some(err),
            Self::EmptyDocument
            | Self::DocumentExceedsMaxBytes { .. }
            | Self::InvalidJsonSyntax { .. }
            | Self::RootNotJsonObject
            | Self::UnknownSettingKey { .. }
            | Self::MissingRequiredField { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::EndpointUrlLengthOutOfBounds { .. }
            | Self::EndpointUrlRequiresHttpsScheme
            | Self::EndpointUrlContainsForbiddenComponent
            | Self::EndpointUrlInvalidHost
            | Self::EndpointUrlInvalidPort
            | Self::EndpointUrlInvalidPath
            | Self::ZeroRttForbidden
            | Self::InvalidPinnedKeyCommitmentHex { .. }
            | Self::EmptyAdmittedChainIds
            | Self::AdmittedChainIdsExceedMaximum { .. }
            | Self::MissingQuotaFormsForChainPq
            | Self::UnexpectedQuotaFormsWithoutChainPq
            | Self::EmptyAcceptedActions
            | Self::AcceptedActionsExceedMaximum { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::NonzeroPaidSponsorshipForbidden
            | Self::InvalidReplayKeyingMode { .. }
            | Self::CallPayloadBoundOutOfBounds { .. }
            | Self::WireResponseBoundOutOfBounds { .. }
            | Self::SponsorUnitsOutOfBounds { .. }
            | Self::IdentityWindowLimitBelowIntentLimit { .. }
            | Self::GlobalWindowLimitBelowIdentityLimit { .. }
            | Self::LiabilityWindowDurationOutOfBounds { .. }
            | Self::MaxIntentsPerIdentityWindowOutOfBounds { .. }
            | Self::LiabilityExposureOverflow { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::MaxRetryAttemptsOutOfBounds { .. }
            | Self::InitialBackoffOutOfBounds { .. }
            | Self::MaxBackoffOutOfBounds { .. }
            | Self::MaxBackoffBelowInitialBackoff { .. }
            | Self::MaxBackoffExceedsCallDeadline { .. } => None,
        }
    }
}
