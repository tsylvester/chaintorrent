//! Secret-free `Display` and `std::error::Error` implementations for [`DiscoveryDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::DiscoveryDeclarationError;

impl Display for DiscoveryDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name {:?} in discovery declaration domain {}",
                unrecognized_name,
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {} in discovery declaration domain {}",
                wire_code,
                domain.name()
            ),
            Self::EmptyExpectedChainLocatorForms => write!(
                f,
                "seeder_map inner chain-read expectation requires at least one expected Deployment.locators form"
            ),
            Self::RootOnlyLocatorInChainDeploymentExpectation { offending_form } => write!(
                f,
                "seeder_map inner chain-read expectation refuses RootOnly locator form {offending_form:?}"
            ),
            Self::EmptySupportedEndpointKinds => write!(
                f,
                "seeder_map inner chain-read expectation requires at least one supported endpoint kind"
            ),
            Self::MissingOverlayRelaySupportOnSeederMap => write!(
                f,
                "seeder_map inner chain-read expectation must include CandidatePeerEndpointKind::OverlayRelay"
            ),
            Self::EmptyAcceptedQueryForms => {
                write!(
                    f,
                    "discovery member declaration requires at least one accepted query form"
                )
            }
            Self::EmptySupportedOutputCodecs => write!(
                f,
                "discovery member declaration requires at least one supported output codec"
            ),
            Self::CandidateLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "per-source candidate limit {actual_limit} lies outside {min_limit}..={max_limit}"
            ),
            Self::UnexpectedInnerServiceOnNonSeederMap { member } => write!(
                f,
                "discovery member {} must not declare a seeder_map inner chain-read expectation",
                member.name()
            ),
            Self::MissingSeederMapInnerChainExpectation => write!(
                f,
                "discovery member seeder_map must declare its inner Deployment.locators chain-read expectation"
            ),
            Self::PostAdmissionFailureFlagDisabled { member } => write!(
                f,
                "discovery member {} must declare post-admission failure capability",
                member.name()
            ),
            Self::EmptyConfiguredSources => write!(
                f,
                "discovery stage plan requires at least one configured discovery source"
            ),
            Self::AggregatedCandidateLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "aggregated candidate limit {actual_limit} lies outside {min_limit}..={max_limit}"
            ),
            Self::EmptyQueryLocators => {
                write!(
                    f,
                    "discovery locator query requires at least one swarm locator"
                )
            }
            Self::TooManyQueryLocators {
                actual_count,
                max_count,
            } => write!(
                f,
                "discovery locator query count {actual_count} exceeds maximum {max_count}"
            ),
            Self::PrimaryQueryLocatorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "primary query locator form {actual_form:?} does not match declared query form {expected_form:?}"
            ),
            Self::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                actual_form,
            } => write!(
                f,
                "secondary multi-homed locator form {actual_form:?} does not match expected scope {} and scheme {}",
                expected_scope.name(),
                expected_scheme_id.name()
            ),
            Self::MemberBatchExceedsSourceLimit {
                actual_count,
                max_count,
            } => write!(
                f,
                "discovery member candidate batch count {actual_count} exceeds per-source limit {max_count}"
            ),
            Self::MemberCandidateFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "member candidate peer form {actual_form:?} does not match expected form {expected_form:?}"
            ),
            Self::AggregatedCandidateCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "aggregated candidate peer count {actual_count} exceeds maximum {max_count}"
            ),
            Self::AggregatedCandidateFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "aggregated candidate peer form {actual_form:?} does not match expected stage form {expected_form:?}"
            ),
        }
    }
}

impl Error for DiscoveryDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
