//! Error conversions, secret-free [`fmt::Display`] formatting, and [`Error::source`]
//! implementations for [`LocalDiscoveryDeclarationError`].

use std::error::Error;
use std::fmt;

use discovery_port::declaration::DiscoveryDeclarationError;

use super::interface::LocalDiscoveryDeclarationError;

impl From<DiscoveryDeclarationError> for LocalDiscoveryDeclarationError {
    fn from(source: DiscoveryDeclarationError) -> Self {
        Self::DiscoveryDeclaration(source)
    }
}

impl fmt::Display for LocalDiscoveryDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiscoveryDeclaration(source) => {
                write!(f, "local discovery declaration upstream error: {source}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized local discovery declaration identifier `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::UnexpectedMemberIdentifier { actual_identifier } => write!(
                f,
                "unexpected discovery member identifier `{}`; expected `local`",
                actual_identifier.name()
            ),
            Self::MissingAcceptedQueryForm { missing_form } => write!(
                f,
                "local discovery declaration missing required accepted query form `{missing_form:?}`"
            ),
            Self::UnexpectedEmissionPolicy { actual_policy } => write!(
                f,
                "unexpected local discovery emission policy `{actual_policy:?}`; expected `ObservedUnfiltered`"
            ),
            Self::MissingSupportedOutputCodec { missing_codec } => write!(
                f,
                "local discovery declaration missing required supported output codec `{missing_codec:?}`"
            ),
            Self::UnexpectedInnerServiceExpectation => write!(
                f,
                "local discovery declaration must declare DiscoveryInnerServiceExpectation::None"
            ),
            Self::InvalidEffectOrFailurePosture => write!(
                f,
                "local discovery declaration violated ReadOnlyNonIrreversible, SafeIdempotentRetry, or post-admission failure posture"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "local discovery call deadline {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "local discovery initial retry backoff {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "local discovery retry backoff ceiling {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                f,
                "local discovery retry backoff ceiling {ceiling_millis} ms is below initial delay {initial_millis} ms"
            ),
            Self::MaxRetryAttemptsOutOfBounds {
                actual_attempts,
                min_attempts,
                max_attempts,
            } => write!(
                f,
                "local discovery max retry attempts {actual_attempts} is outside inclusive bounds {min_attempts}..={max_attempts}"
            ),
            Self::ScopeBoundsMismatch { scope_kind } => write!(
                f,
                "local discovery declaration bounds disagreed with scope `{}`",
                scope_kind.name()
            ),
            Self::InterfaceScopeWideningRefused {
                parent_scope,
                requested_scope,
            } => write!(
                f,
                "cannot widen local discovery interface scope from `{}` to `{}`",
                parent_scope.name(),
                requested_scope.name()
            ),
            Self::CandidateLimitWideningRefused {
                parent_limit,
                requested_limit,
            } => write!(
                f,
                "cannot widen local discovery per-query candidate limit from {parent_limit} to {requested_limit}"
            ),
            Self::CallDeadlineWideningRefused {
                parent_deadline_millis,
                requested_deadline_millis,
            } => write!(
                f,
                "cannot widen local discovery call deadline from {parent_deadline_millis} to {requested_deadline_millis} ms"
            ),
            Self::RetryInitialBackoffWideningRefused {
                parent_millis,
                requested_millis,
            } => write!(
                f,
                "cannot widen local discovery initial retry backoff from {parent_millis} to {requested_millis} ms"
            ),
            Self::RetryBackoffCeilingWideningRefused {
                parent_millis,
                requested_millis,
            } => write!(
                f,
                "cannot widen local discovery retry backoff ceiling from {parent_millis} to {requested_millis} ms"
            ),
            Self::MaxRetryAttemptsWideningRefused {
                parent_attempts,
                requested_attempts,
            } => write!(
                f,
                "cannot widen local discovery max retry attempts from {parent_attempts} to {requested_attempts}"
            ),
            Self::PlanExcludesLocalSource => write!(
                f,
                "discovery stage plan excludes DiscoveryIdentifier::Local"
            ),
            Self::PlanOutputCodecUnaccepted { output_codec_kind } => write!(
                f,
                "discovery stage plan output codec `{output_codec_kind:?}` is not accepted by local discovery declaration"
            ),
            Self::PlanCandidatesPerSourceExceedsDeclaration {
                requested_limit,
                declared_limit,
            } => write!(
                f,
                "discovery stage plan requests {requested_limit} candidates per source, exceeding declared limit {declared_limit}"
            ),
        }
    }
}

impl Error for LocalDiscoveryDeclarationError {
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
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::RetryInitialBackoffOutOfBounds { .. }
            | Self::RetryBackoffCeilingOutOfBounds { .. }
            | Self::BackoffCeilingBelowInitialDelay { .. }
            | Self::MaxRetryAttemptsOutOfBounds { .. }
            | Self::ScopeBoundsMismatch { .. }
            | Self::InterfaceScopeWideningRefused { .. }
            | Self::CandidateLimitWideningRefused { .. }
            | Self::CallDeadlineWideningRefused { .. }
            | Self::RetryInitialBackoffWideningRefused { .. }
            | Self::RetryBackoffCeilingWideningRefused { .. }
            | Self::MaxRetryAttemptsWideningRefused { .. }
            | Self::PlanExcludesLocalSource
            | Self::PlanOutputCodecUnaccepted { .. }
            | Self::PlanCandidatesPerSourceExceedsDeclaration { .. } => None,
        }
    }
}
