//! Secret-free `Debug`, `Display`, `PartialEq`, and `Eq` trait implementations for [`super::RelayerSubmissionCause`].

use std::fmt;

use chain_forms_port::error::ChainFormsError;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
};

use super::interface::RelayerSubmissionCause;

fn chain_forms_errors_equal(left: &ChainFormsError, right: &ChainFormsError) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.disposition() == right.disposition()
            && left.context() == right.context()
            && left.refusal_detail() == right.refusal_detail()
    }
}

impl fmt::Debug for RelayerSubmissionCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsChannelRejected {
                stage,
                profile_form,
            } => formatter
                .debug_struct("TlsChannelRejected")
                .field("stage", stage)
                .field("profile_form", profile_form)
                .finish(),
            Self::TransportFault {
                stage,
                http_status_code,
                retry_after_seconds,
                attempts_made,
            } => formatter
                .debug_struct("TransportFault")
                .field("stage", stage)
                .field("http_status_code", http_status_code)
                .field("retry_after_seconds", retry_after_seconds)
                .field("attempts_made", attempts_made)
                .finish(),
            Self::WireResponseRejected {
                rejection,
                http_status_code,
                observed_body_bytes,
            } => formatter
                .debug_struct("WireResponseRejected")
                .field("rejection", rejection)
                .field("http_status_code", http_status_code)
                .field("observed_body_bytes", observed_body_bytes)
                .finish(),
            Self::NonzeroPaidIntentRefused { payment_class } => formatter
                .debug_struct("NonzeroPaidIntentRefused")
                .field("payment_class", payment_class)
                .finish(),
            Self::UnsponsorableActionRefused { action_kind } => formatter
                .debug_struct("UnsponsorableActionRefused")
                .field("action_kind", action_kind)
                .finish(),
            Self::LiabilityCeilingBreached {
                requested_sponsor_units,
                ceiling_sponsor_units,
                quota_form,
            } => formatter
                .debug_struct("LiabilityCeilingBreached")
                .field("requested_sponsor_units", requested_sponsor_units)
                .field("ceiling_sponsor_units", ceiling_sponsor_units)
                .field("quota_form", quota_form)
                .finish(),
            Self::NonceReplayRejected {
                replay_mode,
                chain_namespace,
                intent_nonce,
            } => formatter
                .debug_struct("NonceReplayRejected")
                .field("replay_mode", replay_mode)
                .field("chain_namespace", chain_namespace)
                .field("intent_nonce", intent_nonce)
                .finish(),
            Self::SponsorshipFormRejected {
                envelope_form,
                quota_form,
                chain_namespace,
            } => formatter
                .debug_struct("SponsorshipFormRejected")
                .field("envelope_form", envelope_form)
                .field("quota_form", quota_form)
                .field("chain_namespace", chain_namespace)
                .finish(),
            Self::DeclarationMismatch(error) => formatter
                .debug_tuple("DeclarationMismatch")
                .field(error)
                .finish(),
            Self::ClockPort { operation, source } => formatter
                .debug_struct("ClockPort")
                .field("operation", operation)
                .field("source", source)
                .finish(),
            Self::IdempotencyStorePort { operation, source } => formatter
                .debug_struct("IdempotencyStorePort")
                .field("operation", operation)
                .field("source", source)
                .finish(),
            Self::SignaturePort { operation, source } => formatter
                .debug_struct("SignaturePort")
                .field("operation", operation)
                .field("source", source)
                .finish(),
            Self::ChainFormsPort { operation, source } => formatter
                .debug_struct("ChainFormsPort")
                .field("operation", operation)
                .field("source", source)
                .finish(),
            Self::ChainPort { operation, source } => formatter
                .debug_struct("ChainPort")
                .field("operation", operation)
                .field("source", source)
                .finish(),
        }
    }
}

impl fmt::Display for RelayerSubmissionCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsChannelRejected {
                stage,
                profile_form,
            } => write!(
                formatter,
                "tls channel rejected at stage `{}` for profile `{}`",
                stage.name(),
                profile_form.name()
            ),
            Self::TransportFault {
                stage,
                http_status_code,
                retry_after_seconds,
                attempts_made,
            } => write!(
                formatter,
                "transport fault at stage `{}` (http_status={http_status_code:?}, retry_after_seconds={retry_after_seconds:?}, attempts_made={attempts_made})",
                stage.name()
            ),
            Self::WireResponseRejected {
                rejection,
                http_status_code,
                observed_body_bytes,
            } => write!(
                formatter,
                "wire response rejected with `{}` (http_status={http_status_code:?}, observed_body_bytes={observed_body_bytes})",
                rejection.name()
            ),
            Self::NonzeroPaidIntentRefused { payment_class } => write!(
                formatter,
                "nonzero paid intent `{}` refused on sponsored relayer route",
                payment_class.name()
            ),
            Self::UnsponsorableActionRefused { action_kind } => write!(
                formatter,
                "unsponsorable action `{}` refused on sponsored relayer route",
                action_kind.name()
            ),
            Self::LiabilityCeilingBreached {
                requested_sponsor_units,
                ceiling_sponsor_units,
                quota_form,
            } => write!(
                formatter,
                "sponsorship liability ceiling breached (requested={requested_sponsor_units}, ceiling={ceiling_sponsor_units}, quota_form={:?})",
                quota_form.map(QuotaAllowanceFormDescriptor::name)
            ),
            Self::NonceReplayRejected {
                replay_mode,
                chain_namespace,
                intent_nonce,
            } => write!(
                formatter,
                "nonce replay rejected (replay_mode=`{}`, chain_namespace=`{}`, has_nonce={})",
                replay_mode.name(),
                chain_namespace.name(),
                intent_nonce.is_some()
            ),
            Self::SponsorshipFormRejected {
                envelope_form,
                quota_form,
                chain_namespace,
            } => write!(
                formatter,
                "sponsorship form rejected on chain_namespace `{}` (envelope_form={:?}, quota_form={:?})",
                chain_namespace.name(),
                envelope_form.map(SponsorshipEnvelopeFormDescriptor::name),
                quota_form.map(QuotaAllowanceFormDescriptor::name)
            ),
            Self::DeclarationMismatch(error) => write!(formatter, "declaration mismatch: {error}"),
            Self::ClockPort { operation, source } => write!(
                formatter,
                "inner clock port `{}` failed: {source}",
                operation.name()
            ),
            Self::IdempotencyStorePort { operation, source } => write!(
                formatter,
                "inner idempotency_store port `{}` failed: {source}",
                operation.name()
            ),
            Self::SignaturePort { operation, source } => write!(
                formatter,
                "inner signature port `{}` failed: {source}",
                operation.name()
            ),
            Self::ChainFormsPort { operation, source } => write!(
                formatter,
                "inner chain_forms port `{}` failed: {source}",
                operation.name()
            ),
            Self::ChainPort { operation, source } => write!(
                formatter,
                "inner chain port `{}` failed: {source}",
                operation.name()
            ),
        }
    }
}

impl PartialEq for RelayerSubmissionCause {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::TlsChannelRejected {
                stage,
                profile_form,
            } => {
                if let Self::TlsChannelRejected {
                    stage: other_stage,
                    profile_form: other_profile,
                } = other
                {
                    stage == other_stage && profile_form == other_profile
                } else {
                    false
                }
            }
            Self::TransportFault {
                stage,
                http_status_code,
                retry_after_seconds,
                attempts_made,
            } => {
                if let Self::TransportFault {
                    stage: other_stage,
                    http_status_code: other_status,
                    retry_after_seconds: other_retry,
                    attempts_made: other_attempts,
                } = other
                {
                    stage == other_stage
                        && http_status_code == other_status
                        && retry_after_seconds == other_retry
                        && attempts_made == other_attempts
                } else {
                    false
                }
            }
            Self::WireResponseRejected {
                rejection,
                http_status_code,
                observed_body_bytes,
            } => {
                if let Self::WireResponseRejected {
                    rejection: other_rejection,
                    http_status_code: other_status,
                    observed_body_bytes: other_bytes,
                } = other
                {
                    rejection == other_rejection
                        && http_status_code == other_status
                        && observed_body_bytes == other_bytes
                } else {
                    false
                }
            }
            Self::NonzeroPaidIntentRefused { payment_class } => {
                if let Self::NonzeroPaidIntentRefused {
                    payment_class: other_class,
                } = other
                {
                    payment_class == other_class
                } else {
                    false
                }
            }
            Self::UnsponsorableActionRefused { action_kind } => {
                if let Self::UnsponsorableActionRefused {
                    action_kind: other_action,
                } = other
                {
                    action_kind == other_action
                } else {
                    false
                }
            }
            Self::LiabilityCeilingBreached {
                requested_sponsor_units,
                ceiling_sponsor_units,
                quota_form,
            } => {
                if let Self::LiabilityCeilingBreached {
                    requested_sponsor_units: other_requested,
                    ceiling_sponsor_units: other_ceiling,
                    quota_form: other_quota,
                } = other
                {
                    requested_sponsor_units == other_requested
                        && ceiling_sponsor_units == other_ceiling
                        && quota_form == other_quota
                } else {
                    false
                }
            }
            Self::NonceReplayRejected {
                replay_mode,
                chain_namespace,
                intent_nonce,
            } => {
                if let Self::NonceReplayRejected {
                    replay_mode: other_mode,
                    chain_namespace: other_ns,
                    intent_nonce: other_nonce,
                } = other
                {
                    replay_mode == other_mode
                        && chain_namespace == other_ns
                        && intent_nonce == other_nonce
                } else {
                    false
                }
            }
            Self::SponsorshipFormRejected {
                envelope_form,
                quota_form,
                chain_namespace,
            } => {
                if let Self::SponsorshipFormRejected {
                    envelope_form: other_env,
                    quota_form: other_quota,
                    chain_namespace: other_ns,
                } = other
                {
                    envelope_form == other_env
                        && quota_form == other_quota
                        && chain_namespace == other_ns
                } else {
                    false
                }
            }
            Self::DeclarationMismatch(error) => {
                if let Self::DeclarationMismatch(other_error) = other {
                    error == other_error
                } else {
                    false
                }
            }
            Self::ClockPort { operation, source } => {
                if let Self::ClockPort {
                    operation: other_op,
                    source: other_source,
                } = other
                {
                    operation == other_op && source == other_source
                } else {
                    false
                }
            }
            Self::IdempotencyStorePort { operation, source } => {
                if let Self::IdempotencyStorePort {
                    operation: other_op,
                    source: other_source,
                } = other
                {
                    operation == other_op && source == other_source
                } else {
                    false
                }
            }
            Self::SignaturePort { operation, source } => {
                if let Self::SignaturePort {
                    operation: other_op,
                    source: other_source,
                } = other
                {
                    operation == other_op && source == other_source
                } else {
                    false
                }
            }
            Self::ChainFormsPort { operation, source } => {
                if let Self::ChainFormsPort {
                    operation: other_op,
                    source: other_source,
                } = other
                {
                    operation == other_op && chain_forms_errors_equal(source, other_source)
                } else {
                    false
                }
            }
            Self::ChainPort { operation, source } => {
                if let Self::ChainPort {
                    operation: other_op,
                    source: other_source,
                } = other
                {
                    operation == other_op && source == other_source
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for RelayerSubmissionCause {}
