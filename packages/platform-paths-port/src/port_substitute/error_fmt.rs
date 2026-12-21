//! Secret-free canonical `Display`, `std::error::Error`, and metadata-only `Debug` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface_contract::{
    PlatformPathsPortContractDeps, PlatformPathsPortContractViolation,
};
use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsSubstituteError,
    PlatformPathsSubstituteMemberError,
};
use super::interface_substitute::PlatformPathsPortSubstitute;

impl fmt::Display for PlatformPathsSubstituteMemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostPlatformUnsupported { member } => write!(
                f,
                "platform-paths substitute member {} reported unsupported host platform",
                member.name()
            ),
            Self::PrincipalProfileInaccessible {
                member,
                permission_scope,
            } => write!(
                f,
                "platform-paths substitute member {} could not access holder profile for permission scope {}",
                member.name(),
                permission_scope.name()
            ),
            Self::HostEnvironmentRootInvalid { member, store_root } => write!(
                f,
                "platform-paths substitute member {} rejected invalid host environment setting for store root {}",
                member.name(),
                store_root.name()
            ),
            Self::DiscoveryDeadlineElapsed {
                member,
                deadline_millis,
            } => write!(
                f,
                "platform-paths substitute member {} exceeded discovery deadline of {deadline_millis} ms",
                member.name()
            ),
            Self::OsDirectoryApiUnavailable { member } => write!(
                f,
                "platform-paths substitute member {} reported OS directory discovery API unavailable",
                member.name()
            ),
            Self::TransientDiscoveryExhausted {
                member,
                failure_class,
                attempts_made,
            } => write!(
                f,
                "platform-paths substitute member {} exhausted transient discovery failure {} after {attempts_made} attempts",
                member.name(),
                failure_class.name()
            ),
        }
    }
}

impl Error for PlatformPathsSubstituteMemberError {}

impl fmt::Display for PlatformPathsSubstituteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName { domain } => write!(
                f,
                "unrecognized platform-paths substitute identifier name in domain {}",
                domain.name()
            ),
            Self::OutOfRangeWireCode { domain, wire_code } => write!(
                f,
                "out-of-range platform-paths substitute wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::LayoutProfilePathSyntaxMismatch {
                declared_path_syntax,
                profile_path_syntax,
            } => write!(
                f,
                "platform-paths substitute layout profile path syntax {} disagrees with declared path syntax {}",
                profile_path_syntax.name(),
                declared_path_syntax.name()
            ),
            Self::RepointedPathOverrideExceedsCeiling {
                store_root,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "platform-paths substitute repointed override for store root {} has {actual_bytes} bytes exceeding maximum {max_bytes}",
                store_root.name()
            ),
            Self::ZeroRetryBudgetForTransientRecoveryContract => f.write_str(
                "platform-paths substitute contract bundle requires retry-enabled call bounds with at least one retry attempt and transient failure class",
            ),
        }
    }
}

impl Error for PlatformPathsSubstituteError {}

impl fmt::Display for PlatformPathsPortContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOuterRefusalFixture { missing_scenario } => write!(
                f,
                "platform-paths port contract missing required outer-refusal fixture for scenario {}",
                missing_scenario.name()
            ),
            Self::MissingTransientRecoveryFixture => f.write_str(
                "platform-paths port contract missing required transient_recovery_port fixture for complete deterministic verification",
            ),
            Self::ProducerOrConsumerContract { stage, violation } => write!(
                f,
                "platform-paths port contract failed delegated stage {}: {violation}",
                stage.name()
            ),
            Self::UnexpectedAcceptanceFailure { stage, refusal } => write!(
                f,
                "platform-paths port contract stage {} encountered unexpected acceptance refusal: {refusal}",
                stage.name()
            ),
            Self::SampleGenerationFailed { stage } => write!(
                f,
                "platform-paths port contract seeded sample generation failed at stage {}",
                stage.name()
            ),
            Self::AcceptedProbeCallRefused {
                stage,
                member,
                disposition,
            } => write!(
                f,
                "platform-paths port contract member {} refused accepted probe at stage {} with disposition {}",
                member.name(),
                stage.name(),
                disposition.name()
            ),
            Self::ProbeReceiptOrDigestFailed {
                stage,
                product_error,
            } => write!(
                f,
                "platform-paths port contract receipt decode or keyed digest failed at stage {}: {product_error}",
                stage.name()
            ),
            Self::NonDeterministicRepeatDiscovery { member } => write!(
                f,
                "platform-paths port contract member {} emitted non-deterministic repeat discovery across distinct execution keys",
                member.name()
            ),
            Self::CoincidingPathsAcrossDistinctPrincipals {
                member,
                principal_form,
                left_root,
                right_root,
            } => write!(
                f,
                "platform-paths port contract member {} emitted coinciding store roots {} and {} across distinct {} principals",
                member.name(),
                left_root.name(),
                right_root.name(),
                principal_form.name()
            ),
            Self::CoincidingPathsAcrossPermissionScopes {
                member,
                left_root,
                right_root,
            } => write!(
                f,
                "platform-paths port contract member {} emitted coinciding store roots {} and {} across holder and service permission scopes",
                member.name(),
                left_root.name(),
                right_root.name()
            ),
            Self::OuterRefusalUnexpectedlySucceeded { scenario, member } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} unexpectedly succeeded on member {}",
                scenario.name(),
                member.name()
            ),
            Self::OuterRefusalDispositionMismatch {
                scenario,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} returned disposition {} instead of expected {}",
                scenario.name(),
                actual_disposition.name(),
                expected_disposition.name()
            ),
            Self::OuterRefusalMissingOpaqueMemberSource { scenario } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} omitted required opaque member error source",
                scenario.name()
            ),
            Self::OuterRefusalContextMismatch {
                scenario,
                expected_capability,
                actual_capability,
                expected_action,
                actual_action,
            } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} returned context ({}, {}) instead of expected ({}, {})",
                scenario.name(),
                actual_capability.name(),
                actual_action.name(),
                expected_capability.name(),
                expected_action.name()
            ),
            Self::OuterRefusalMemberOrKeyAttributionMismatch { scenario } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} omitted exact member or execution_key attribution",
                scenario.name()
            ),
            Self::OuterRefusalUnexpectedSingleUseRecovery { scenario, count } => write!(
                f,
                "platform-paths port contract outer-refusal scenario {} carried {count} unexpected single-use or secret recovery entries",
                scenario.name()
            ),
            Self::TransientRecoveryRefused {
                member,
                disposition,
            } => write!(
                f,
                "platform-paths port contract transient recovery fixture refused on member {} with disposition {}",
                member.name(),
                disposition.name()
            ),
            Self::TransientRecoveryOutputInvalid {
                member,
                product_error,
            } => write!(
                f,
                "platform-paths port contract transient recovery fixture on member {} emitted invalid six-root bundle: {product_error}",
                member.name()
            ),
        }
    }
}

impl Error for PlatformPathsPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerOrConsumerContract { violation, .. } => Some(violation),
            Self::UnexpectedAcceptanceFailure { refusal, .. } => Some(refusal),
            Self::ProbeReceiptOrDigestFailed { product_error, .. }
            | Self::TransientRecoveryOutputInvalid { product_error, .. } => Some(product_error),
            Self::MissingOuterRefusalFixture { .. }
            | Self::MissingTransientRecoveryFixture
            | Self::SampleGenerationFailed { .. }
            | Self::AcceptedProbeCallRefused { .. }
            | Self::NonDeterministicRepeatDiscovery { .. }
            | Self::CoincidingPathsAcrossDistinctPrincipals { .. }
            | Self::CoincidingPathsAcrossPermissionScopes { .. }
            | Self::OuterRefusalUnexpectedlySucceeded { .. }
            | Self::OuterRefusalDispositionMismatch { .. }
            | Self::OuterRefusalMissingOpaqueMemberSource { .. }
            | Self::OuterRefusalContextMismatch { .. }
            | Self::OuterRefusalMemberOrKeyAttributionMismatch { .. }
            | Self::OuterRefusalUnexpectedSingleUseRecovery { .. }
            | Self::TransientRecoveryRefused { .. } => None,
        }
    }
}

impl fmt::Debug for PlatformPathsPortSubstitute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f.debug_struct("PlatformPathsPortSubstitute")
            .field("member", &self.declaration.member().name())
            .field("path_syntax", &self.declaration.path_syntax().name())
            .field("layout_profile", &self.layout_profile.name())
            .field("service_state", &guard.service_state)
            .field(
                "repointed_store_root_count",
                &guard.repointed_store_roots.len(),
            )
            .field(
                "total_discover_invocations",
                &guard.total_discover_invocations,
            )
            .field(
                "total_host_lookup_attempts",
                &guard.total_host_lookup_attempts,
            )
            .field("recorded_call_count", &guard.recorded_calls.len())
            .finish()
    }
}

impl fmt::Debug for PlatformPathsPortContractDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let refusal_scenarios: Vec<PlatformPathsOuterRefusalScenario> =
            self.refusal_fixtures.keys().copied().collect();
        f.debug_struct("PlatformPathsPortContractDeps")
            .field("healthy_member", &self.healthy_member)
            .field("refusal_scenarios", &refusal_scenarios)
            .field(
                "has_transient_recovery_port",
                &self.transient_recovery_port.is_some(),
            )
            .finish()
    }
}
