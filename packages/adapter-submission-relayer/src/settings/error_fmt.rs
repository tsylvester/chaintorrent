//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`RelayerSubmissionSettingsError`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::RelayerSubmissionSettingsError;

impl Display for RelayerSubmissionSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::IntentAndVoucherForms(inner) => {
                write!(f, "intent and voucher forms error: {inner}")
            }
            Self::SubmissionDeclaration(inner) => {
                write!(f, "submission declaration error: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for relayer settings domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for relayer settings domain '{}'",
                domain.name()
            ),
            Self::InvalidMaxDocumentBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "max_document_bytes {actual_bytes} lies outside 1..={max_bytes}"
            ),
            Self::EmptySettingsDocument => write!(f, "relayer settings JSON document is empty"),
            Self::SettingsDocumentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "relayer settings JSON document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidSettingsJsonSyntax => {
                write!(f, "relayer settings document contains invalid JSON syntax")
            }
            Self::SettingsDocumentNotObject => {
                write!(f, "relayer settings JSON document must be a JSON object")
            }
            Self::UnknownSettingsField { field_name } => {
                write!(f, "unrecognized relayer settings field '{field_name}'")
            }
            Self::MissingRequiredSettingsField { field } => {
                write!(
                    f,
                    "missing required relayer settings field '{}'",
                    field.name()
                )
            }
            Self::InvalidSettingsFieldType {
                field,
                expected_type,
            } => write!(
                f,
                "relayer settings field '{}' must have JSON type '{}'",
                field.name(),
                expected_type.name()
            ),
            Self::DuplicateArrayEntry { field, entry_name } => write!(
                f,
                "duplicate entry '{entry_name}' in relayer settings array field '{}'",
                field.name()
            ),
            Self::InvalidPinnedKeyCommitmentHex { byte_length } => write!(
                f,
                "pinned_mldsa87_key_commitment_hex (byte length {byte_length}) must be 128 lowercase hex characters"
            ),
            Self::EndpointUrlLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "relayer endpoint URL byte length {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::EndpointUrlRequiresHttpsScheme => {
                write!(f, "relayer endpoint URL must use lowercase https:// scheme")
            }
            Self::EndpointUrlContainsForbiddenCharacter => {
                write!(
                    f,
                    "relayer endpoint URL contains non-ASCII, whitespace, or control bytes"
                )
            }
            Self::EndpointUrlContainsUserinfo => {
                write!(
                    f,
                    "relayer endpoint URL must not contain embedded userinfo credentials"
                )
            }
            Self::EndpointUrlContainsQueryOrFragment => {
                write!(
                    f,
                    "relayer endpoint URL must not contain query or fragment components"
                )
            }
            Self::EndpointUrlInvalidAuthority => {
                write!(
                    f,
                    "relayer endpoint URL contains an empty or invalid host authority"
                )
            }
            Self::EndpointUrlInvalidPort => {
                write!(f, "relayer endpoint URL contains an invalid port number")
            }
            Self::EndpointUrlInvalidPathTraversal => {
                write!(
                    f,
                    "relayer endpoint URL path contains dot traversal segments"
                )
            }
            Self::TlsProfileRequiresPinnedMlDsa87Channel { actual_form } => write!(
                f,
                "relayer TLS profile must use pinned_ml_dsa_87_channel, got '{}'",
                actual_form.name()
            ),
            Self::EmptyAcceptedChainNamespaces => {
                write!(f, "accepted_chain_namespaces must not be empty")
            }
            Self::EmptyAcceptedSponsorshipEnvelopeForms => {
                write!(f, "accepted_sponsorship_envelope_forms must not be empty")
            }
            Self::SponsorshipNamespaceSetMismatch => write!(
                f,
                "accepted_sponsorship_envelope_forms namespaces must match accepted_chain_namespaces"
            ),
            Self::MissingQuotaAllowanceFormsForChainPq => write!(
                f,
                "accepted_quota_allowance_forms must be non-empty when chainpq is accepted"
            ),
            Self::UnexpectedQuotaAllowanceFormsWithoutChainPq => write!(
                f,
                "accepted_quota_allowance_forms must be empty when chainpq is excluded"
            ),
            Self::EmptyAcceptedActions => write!(f, "accepted_actions must not be empty"),
            Self::AcceptedActionCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "accepted_actions count {actual_count} exceeds maximum {max_count}"
            ),
            Self::UnsponsorableActionRefused { action_kind } => write!(
                f,
                "action '{}' is not sponsorable on the free path",
                action_kind.name()
            ),
            Self::EmptySupportedConfirmationTiers => {
                write!(f, "supported_confirmation_tiers must not be empty")
            }
            Self::CallPayloadBoundOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_call_payload_bytes {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::ResponseBodyBoundOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_response_body_bytes {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::PerIntentSponsorUnitsOutOfBounds {
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "max_per_intent_sponsor_units {actual_units} lies outside {min_units}..={max_units}"
            ),
            Self::PerIdentityWindowUnitsOutOfBounds {
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "max_per_identity_window_units {actual_units} lies outside {min_units}..={max_units}"
            ),
            Self::GlobalWindowUnitsOutOfBounds {
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "max_global_window_units {actual_units} lies outside {min_units}..={max_units}"
            ),
            Self::PerIntentExceedsPerIdentityCeiling {
                per_intent_units,
                per_identity_units,
            } => write!(
                f,
                "max_per_intent_sponsor_units {per_intent_units} exceeds max_per_identity_window_units {per_identity_units}"
            ),
            Self::PerIdentityExceedsGlobalCeiling {
                per_identity_units,
                global_units,
            } => write!(
                f,
                "max_per_identity_window_units {per_identity_units} exceeds max_global_window_units {global_units}"
            ),
            Self::QuotaWindowDurationOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "quota_window_duration_seconds {actual_seconds} lies outside {min_seconds}..={max_seconds}"
            ),
            Self::IntentsPerIdentityWindowOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_intents_per_identity_per_window {actual_count} lies outside {min_count}..={max_count}"
            ),
            Self::IdentityWindowExposureExceedsCeiling {
                per_intent_units,
                max_intents,
                max_exposure_units,
            } => write!(
                f,
                "worst-case identity window exposure ({per_intent_units} * {max_intents}) exceeds ceiling {max_exposure_units}"
            ),
            Self::RequestDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "request_deadline_millis {actual_millis} lies outside {min_millis}..={max_millis}"
            ),
            Self::RetryAttemptsExceedsMaximum {
                actual_attempts,
                max_attempts,
            } => write!(
                f,
                "max_retry_attempts {actual_attempts} exceeds maximum {max_attempts}"
            ),
            Self::BackoffMillisOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "backoff millis {actual_millis} lies outside {min_millis}..={max_millis}"
            ),
            Self::InitialBackoffExceedsMaxBackoff {
                initial_millis,
                max_millis,
            } => write!(
                f,
                "initial_backoff_millis {initial_millis} exceeds max_backoff_millis {max_millis}"
            ),
            Self::MaxBackoffExceedsRequestDeadline {
                max_backoff_millis,
                request_deadline_millis,
            } => write!(
                f,
                "max_backoff_millis {max_backoff_millis} exceeds request_deadline_millis {request_deadline_millis}"
            ),
            Self::BackoffMultiplierOutOfBounds {
                actual_multiplier,
                min_multiplier,
                max_multiplier,
            } => write!(
                f,
                "backoff_multiplier {actual_multiplier} lies outside {min_multiplier}..={max_multiplier}"
            ),
        }
    }
}

impl Error for RelayerSubmissionSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::IntentAndVoucherForms(inner) => Some(inner),
            Self::SubmissionDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::InvalidMaxDocumentBytes { .. }
            | Self::EmptySettingsDocument
            | Self::SettingsDocumentExceedsMaximum { .. }
            | Self::InvalidSettingsJsonSyntax
            | Self::SettingsDocumentNotObject
            | Self::UnknownSettingsField { .. }
            | Self::MissingRequiredSettingsField { .. }
            | Self::InvalidSettingsFieldType { .. }
            | Self::DuplicateArrayEntry { .. }
            | Self::InvalidPinnedKeyCommitmentHex { .. }
            | Self::EndpointUrlLengthOutOfBounds { .. }
            | Self::EndpointUrlRequiresHttpsScheme
            | Self::EndpointUrlContainsForbiddenCharacter
            | Self::EndpointUrlContainsUserinfo
            | Self::EndpointUrlContainsQueryOrFragment
            | Self::EndpointUrlInvalidAuthority
            | Self::EndpointUrlInvalidPort
            | Self::EndpointUrlInvalidPathTraversal
            | Self::TlsProfileRequiresPinnedMlDsa87Channel { .. }
            | Self::EmptyAcceptedChainNamespaces
            | Self::EmptyAcceptedSponsorshipEnvelopeForms
            | Self::SponsorshipNamespaceSetMismatch
            | Self::MissingQuotaAllowanceFormsForChainPq
            | Self::UnexpectedQuotaAllowanceFormsWithoutChainPq
            | Self::EmptyAcceptedActions
            | Self::AcceptedActionCountExceedsMaximum { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::EmptySupportedConfirmationTiers
            | Self::CallPayloadBoundOutOfBounds { .. }
            | Self::ResponseBodyBoundOutOfBounds { .. }
            | Self::PerIntentSponsorUnitsOutOfBounds { .. }
            | Self::PerIdentityWindowUnitsOutOfBounds { .. }
            | Self::GlobalWindowUnitsOutOfBounds { .. }
            | Self::PerIntentExceedsPerIdentityCeiling { .. }
            | Self::PerIdentityExceedsGlobalCeiling { .. }
            | Self::QuotaWindowDurationOutOfBounds { .. }
            | Self::IntentsPerIdentityWindowOutOfBounds { .. }
            | Self::IdentityWindowExposureExceedsCeiling { .. }
            | Self::RequestDeadlineOutOfBounds { .. }
            | Self::RetryAttemptsExceedsMaximum { .. }
            | Self::BackoffMillisOutOfBounds { .. }
            | Self::InitialBackoffExceedsMaxBackoff { .. }
            | Self::MaxBackoffExceedsRequestDeadline { .. }
            | Self::BackoffMultiplierOutOfBounds { .. } => None,
        }
    }
}
