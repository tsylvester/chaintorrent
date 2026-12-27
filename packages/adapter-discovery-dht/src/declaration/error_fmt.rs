//! Error conversions, secret-free [`fmt::Display`] formatting, and [`Error::source`]
//! implementations for [`DhtDiscoveryDeclarationError`].

use std::error::Error;
use std::fmt;

use discovery_port::declaration::DiscoveryDeclarationError;

use super::interface::DhtDiscoveryDeclarationError;

impl From<DiscoveryDeclarationError> for DhtDiscoveryDeclarationError {
    fn from(source: DiscoveryDeclarationError) -> Self {
        Self::DiscoveryDeclaration(source)
    }
}

impl fmt::Display for DhtDiscoveryDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiscoveryDeclaration(source) => {
                write!(f, "dht discovery declaration upstream error: {source}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized dht discovery declaration identifier `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::UnexpectedMemberIdentifier { actual_identifier } => write!(
                f,
                "unexpected discovery member identifier `{}`; expected `dht`",
                actual_identifier.name()
            ),
            Self::MissingAcceptedQueryForm { missing_form } => write!(
                f,
                "dht discovery declaration missing required accepted query form `{missing_form:?}`"
            ),
            Self::UnexpectedEmissionPolicy { actual_policy } => write!(
                f,
                "unexpected dht discovery emission policy `{actual_policy:?}`; expected `ObservedUnfiltered`"
            ),
            Self::MissingSupportedOutputCodec { missing_codec } => write!(
                f,
                "dht discovery declaration missing required output codec `{missing_codec:?}`"
            ),
            Self::UnexpectedInnerServiceExpectation => write!(
                f,
                "dht discovery declaration must declare DiscoveryInnerServiceExpectation::None"
            ),
            Self::InvalidEffectOrFailurePosture => write!(
                f,
                "dht discovery declaration violated read-only safe-idempotent retry or post-admission failure posture"
            ),
            Self::QueryFanOutOutOfBounds {
                actual_fan_out,
                min_fan_out,
                max_fan_out,
            } => write!(
                f,
                "dht query_fan_out {actual_fan_out} is outside inclusive bounds {min_fan_out}..={max_fan_out}"
            ),
            Self::MaxConcurrentLookupsOutOfBounds {
                actual_lookups,
                min_lookups,
                max_lookups,
            } => write!(
                f,
                "dht max_concurrent_lookups {actual_lookups} is outside inclusive bounds {min_lookups}..={max_lookups}"
            ),
            Self::MaxUdpDatagramBytesOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "dht max_udp_datagram_bytes {actual_bytes} is outside inclusive bounds {min_bytes}..={max_bytes}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht call_deadline_millis {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht retry_initial_backoff_millis {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht retry_backoff_ceiling_millis {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                f,
                "dht retry_backoff_ceiling_millis {ceiling_millis} ms is below retry_initial_backoff_millis {initial_millis} ms"
            ),
            Self::MaxRetryAttemptsOutOfBounds {
                actual_attempts,
                min_attempts,
                max_attempts,
            } => write!(
                f,
                "dht max_retry_attempts {actual_attempts} is outside inclusive bounds {min_attempts}..={max_attempts}"
            ),
            Self::ScopeBoundsMismatch { scope_kind } => write!(
                f,
                "dht discovery declaration bounds disagreed with scope `{}`",
                scope_kind.name()
            ),
            Self::UdpBindScopeWideningRefused {
                parent_scope,
                requested_scope,
            } => write!(
                f,
                "cannot widen dht udp_bind_scope from `{}` to `{}`",
                parent_scope.name(),
                requested_scope.name()
            ),
            Self::CandidateLimitWideningRefused {
                parent_limit,
                requested_limit,
            } => write!(
                f,
                "cannot widen dht max_candidates_per_query from {parent_limit} to {requested_limit}"
            ),
            Self::QueryFanOutWideningRefused {
                parent_fan_out,
                requested_fan_out,
            } => write!(
                f,
                "cannot widen dht query_fan_out from {parent_fan_out} to {requested_fan_out}"
            ),
            Self::MaxConcurrentLookupsWideningRefused {
                parent_lookups,
                requested_lookups,
            } => write!(
                f,
                "cannot widen dht max_concurrent_lookups from {parent_lookups} to {requested_lookups}"
            ),
            Self::MaxUdpDatagramBytesWideningRefused {
                parent_bytes,
                requested_bytes,
            } => write!(
                f,
                "cannot widen dht max_udp_datagram_bytes from {parent_bytes} to {requested_bytes}"
            ),
            Self::CallDeadlineWideningRefused {
                parent_deadline_millis,
                requested_deadline_millis,
            } => write!(
                f,
                "cannot widen dht call_deadline_millis from {parent_deadline_millis} to {requested_deadline_millis} ms"
            ),
            Self::RetryInitialBackoffWideningRefused {
                parent_millis,
                requested_millis,
            } => write!(
                f,
                "cannot widen dht retry_initial_backoff_millis from {parent_millis} to {requested_millis} ms"
            ),
            Self::RetryBackoffCeilingWideningRefused {
                parent_millis,
                requested_millis,
            } => write!(
                f,
                "cannot widen dht retry_backoff_ceiling_millis from {parent_millis} to {requested_millis} ms"
            ),
            Self::MaxRetryAttemptsWideningRefused {
                parent_attempts,
                requested_attempts,
            } => write!(
                f,
                "cannot widen dht max_retry_attempts from {parent_attempts} to {requested_attempts}"
            ),
            Self::PlanExcludesDhtSource => write!(
                f,
                "stage plan configured_sources does not include DiscoveryIdentifier::Dht"
            ),
            Self::PlanOutputCodecUnaccepted { output_codec_kind } => write!(
                f,
                "stage plan output codec `{output_codec_kind:?}` is not supported by dht discovery declaration"
            ),
            Self::PlanCandidatesPerSourceExceedsDeclaration {
                requested_limit,
                declared_limit,
            } => write!(
                f,
                "stage plan max_candidates_per_source {requested_limit} exceeds dht declaration ceiling {declared_limit}"
            ),
        }
    }
}

impl Error for DhtDiscoveryDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DiscoveryDeclaration(source) => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnexpectedMemberIdentifier { .. }
            | Self::MissingAcceptedQueryForm { .. }
            | Self::UnexpectedEmissionPolicy { .. }
            | Self::MissingSupportedOutputCodec { .. }
            | Self::UnexpectedInnerServiceExpectation
            | Self::InvalidEffectOrFailurePosture
            | Self::QueryFanOutOutOfBounds { .. }
            | Self::MaxConcurrentLookupsOutOfBounds { .. }
            | Self::MaxUdpDatagramBytesOutOfBounds { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::RetryInitialBackoffOutOfBounds { .. }
            | Self::RetryBackoffCeilingOutOfBounds { .. }
            | Self::BackoffCeilingBelowInitialDelay { .. }
            | Self::MaxRetryAttemptsOutOfBounds { .. }
            | Self::ScopeBoundsMismatch { .. }
            | Self::UdpBindScopeWideningRefused { .. }
            | Self::CandidateLimitWideningRefused { .. }
            | Self::QueryFanOutWideningRefused { .. }
            | Self::MaxConcurrentLookupsWideningRefused { .. }
            | Self::MaxUdpDatagramBytesWideningRefused { .. }
            | Self::CallDeadlineWideningRefused { .. }
            | Self::RetryInitialBackoffWideningRefused { .. }
            | Self::RetryBackoffCeilingWideningRefused { .. }
            | Self::MaxRetryAttemptsWideningRefused { .. }
            | Self::PlanExcludesDhtSource
            | Self::PlanOutputCodecUnaccepted { .. }
            | Self::PlanCandidatesPerSourceExceedsDeclaration { .. } => None,
        }
    }
}
