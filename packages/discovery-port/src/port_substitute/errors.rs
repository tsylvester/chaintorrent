//! `Display`, `std::error::Error`, and projection methods for [`super::DiscoveryPortSubstituteError`], [`super::DiscoverySubstituteMemberError`], and [`super::DiscoveryPortContractError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::DiscoveryIdentifier;

use super::interface::{
    DiscoveryOuterEdgeFault, DiscoveryPortSubstituteError, DiscoverySubstituteMemberError,
};
use super::interface_harness::DiscoveryPortContractError;

impl DiscoverySubstituteMemberError {
    /// Returns the attributed [`DiscoveryIdentifier`] for this opaque member error.
    #[must_use]
    pub const fn member(&self) -> DiscoveryIdentifier {
        match self {
            Self::OuterEdgeFault { member, .. }
            | Self::InvalidSeededChainLocator { member, .. }
            | Self::MalformedSeededChainLocator { member, .. }
            | Self::SeededChainLocatorTargetMismatch { member, .. }
            | Self::OversizedInjectionAtHardCeiling { member, .. }
            | Self::MalformedCandidateGenerationFailed { member, .. }
            | Self::StateLockPoisoned { member } => *member,
        }
    }

    /// Returns `Some(fault)` on [`Self::OuterEdgeFault`] and `None` on all other variants.
    #[must_use]
    pub const fn outer_edge_fault(&self) -> Option<DiscoveryOuterEdgeFault> {
        match self {
            Self::OuterEdgeFault { fault, .. } => Some(*fault),
            Self::InvalidSeededChainLocator { .. }
            | Self::MalformedSeededChainLocator { .. }
            | Self::SeededChainLocatorTargetMismatch { .. }
            | Self::OversizedInjectionAtHardCeiling { .. }
            | Self::MalformedCandidateGenerationFailed { .. }
            | Self::StateLockPoisoned { .. } => None,
        }
    }
}

impl Display for DiscoveryPortSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized discovery port substitute identifier name (len={}) for domain {}",
                unrecognized_name.len(),
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown discovery port substitute wire code {wire_code} for domain {}",
                domain.name()
            ),
            Self::EmptyEndpointBatch => f.write_str("discovery bounded endpoint batch is empty"),
            Self::TooManyEndpointsInBatch {
                actual_count,
                max_count,
            } => write!(
                f,
                "discovery endpoint count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TooManyChainDeploymentLocators {
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded chain deployment locator count {actual_count} exceeds maximum {max_count}"
            ),
            Self::RootOnlyChainDeploymentLocator { offending_form } => write!(
                f,
                "seeded chain deployment locator refuses root_only scope ({}, {}, {})",
                offending_form.locator_kind().name(),
                offending_form.scheme_id().name(),
                offending_form.codec_kind().name()
            ),
            Self::TooManyTrackedObjects {
                actual_count,
                max_count,
            } => write!(
                f,
                "tracked object count {actual_count} exceeds substitute capacity {max_count}"
            ),
            Self::TooManyScriptedSteps {
                requested_total,
                max_count,
            } => write!(
                f,
                "requested scripted step total {requested_total} exceeds substitute capacity {max_count}"
            ),
            Self::StateLockPoisoned { member } => write!(
                f,
                "discovery port substitute internal state lock poisoned for member {}",
                member.name()
            ),
        }
    }
}

impl Error for DiscoveryPortSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for DiscoverySubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OuterEdgeFault {
                member,
                fault,
                invocation_sequence,
            } => write!(
                f,
                "member {} encountered outer-edge fault {} on invocation {invocation_sequence}",
                member.name(),
                fault.name()
            ),
            Self::InvalidSeededChainLocator {
                member,
                invocation_sequence,
                offending_form,
            } => write!(
                f,
                "member {} rejected seeded chain locator form ({}, {}, {}) on invocation {invocation_sequence}",
                member.name(),
                offending_form.locator_kind().name(),
                offending_form.scheme_id().name(),
                offending_form.codec_kind().name()
            ),
            Self::MalformedSeededChainLocator {
                member,
                invocation_sequence,
                locator_error,
            } => write!(
                f,
                "member {} rejected malformed seeded chain locator on invocation {invocation_sequence}: {locator_error}",
                member.name()
            ),
            Self::SeededChainLocatorTargetMismatch {
                member,
                invocation_sequence,
                expected_root,
                actual_root,
            } => write!(
                f,
                "member {} rejected seeded chain locator target mismatch (expected scheme {}, actual scheme {}) on invocation {invocation_sequence}",
                member.name(),
                expected_root.scheme_id().name(),
                actual_root.scheme_id().name()
            ),
            Self::OversizedInjectionAtHardCeiling {
                member,
                invocation_sequence,
                effective_limit,
            } => write!(
                f,
                "member {} cannot inject oversized batch above hard ceiling {effective_limit} on invocation {invocation_sequence}",
                member.name()
            ),
            Self::MalformedCandidateGenerationFailed {
                member,
                invocation_sequence,
                deterministic_seed,
            } => write!(
                f,
                "member {} failed deterministic malformed candidate generation for seed {deterministic_seed} on invocation {invocation_sequence}",
                member.name()
            ),
            Self::StateLockPoisoned { member } => write!(
                f,
                "member {} substitute state lock poisoned during port invocation",
                member.name()
            ),
        }
    }
}

impl Error for DiscoverySubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MalformedSeededChainLocator { locator_error, .. } => Some(locator_error),
            Self::OuterEdgeFault { .. }
            | Self::InvalidSeededChainLocator { .. }
            | Self::SeededChainLocatorTargetMismatch { .. }
            | Self::OversizedInjectionAtHardCeiling { .. }
            | Self::MalformedCandidateGenerationFailed { .. }
            | Self::StateLockPoisoned { .. } => None,
        }
    }
}

impl Display for DiscoveryPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "discovery port contract check {} failed for member {}: {}",
            self.failed_check.name(),
            self.member.name(),
            self.diagnostic
        )
    }
}

impl Error for DiscoveryPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
