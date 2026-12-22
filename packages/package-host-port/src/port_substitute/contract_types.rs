//! Closed port-contract check identifier methods, secret-free `Debug`, and [`PackageHostPortContractViolation`] `Display` / `Error::source` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    PackageHostPortContractCheck, PackageHostPortContractDeps, PackageHostPortContractViolation,
};

impl PackageHostPortContractCheck {
    /// Complete ordered array of all six port-contract checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ProducerAndConsumerContracts,
        Self::LoopbackReadinessAndServing,
        Self::AliasOrderIndependenceAndCompetingRoots,
        Self::OfflineAndOnlinePackumentPortability,
        Self::DirectPortLeastAuthorityAndRecovery,
        Self::UnregisteredAliasAndBoundaryRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerContracts => "producer_and_consumer_contracts",
            Self::LoopbackReadinessAndServing => "loopback_readiness_and_serving",
            Self::AliasOrderIndependenceAndCompetingRoots => {
                "alias_order_independence_and_competing_roots"
            }
            Self::OfflineAndOnlinePackumentPortability => {
                "offline_and_online_packument_portability"
            }
            Self::DirectPortLeastAuthorityAndRecovery => "direct_port_least_authority_and_recovery",
            Self::UnregisteredAliasAndBoundaryRefusal => "unregistered_alias_and_boundary_refusal",
        }
    }
}

impl Debug for PackageHostPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageHostPortContractDeps")
            .field("call_deps", &self.call_deps)
            .finish()
    }
}

impl Display for PackageHostPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CallContract(err) => write!(f, "call contract violation: {err}"),
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "port contract target member '{}' is not registered in call_deps",
                identifier.name()
            ),
            Self::EmptyFixtureCoverage { check } => write!(
                f,
                "port contract check '{}' lacks required fixture coverage",
                check.name()
            ),
            Self::SampleEncoding { check, source } => write!(
                f,
                "port contract check '{}' failed sample encoding: {source}",
                check.name()
            ),
            Self::ExpectedSuccessRefused { check, source } => write!(
                f,
                "port contract check '{}' refused a case expected to succeed: {source}",
                check.name()
            ),
            Self::ExpectedRefusalAdmitted {
                check,
                operation_kind,
            } => write!(
                f,
                "port contract check '{}' unexpectedly admitted invalid operation '{}'",
                check.name(),
                operation_kind.name()
            ),
            Self::UnexpectedRefusalDisposition {
                check,
                expected,
                actual,
                source,
            } => write!(
                f,
                "port contract check '{}' expected disposition '{}', got '{}': {source}",
                check.name(),
                expected.name(),
                actual.name()
            ),
            Self::UnexpectedOutputView {
                check,
                operation_kind,
            } => write!(
                f,
                "port contract check '{}' received unexpected output view for operation '{}'",
                check.name(),
                operation_kind.name()
            ),
            Self::AliasOrderDependenceDetected { alias_key } => write!(
                f,
                "client-evidence alias resolution exhibited registration-order dependence for '{}'",
                alias_key.opaque_key_string()
            ),
            Self::MissingCompetingRootsRefusal { alias_key, source } => write!(
                f,
                "competing-roots refusal for '{}' omitted CompetingAliasRoots detail: {source}",
                alias_key.opaque_key_string()
            ),
            Self::PackumentPortabilityViolation {
                package_name,
                upstream_availability,
            } => write!(
                f,
                "portable packument synthesis violated portability semantics for '{}' under '{}'",
                package_name.as_str(),
                upstream_availability.name()
            ),
            Self::DirectPortSingleUseRecoveryMismatch {
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "direct port single-use move recovery mismatch: expected {expected_forms:?}, got {actual_forms:?}"
            ),
        }
    }
}

impl Error for PackageHostPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CallContract(err) => Some(err),
            Self::SampleEncoding { source, .. } => Some(source),
            Self::ExpectedSuccessRefused { source, .. }
            | Self::UnexpectedRefusalDisposition { source, .. }
            | Self::MissingCompetingRootsRefusal { source, .. } => Some(source),
            Self::UnregisteredTargetMember { .. }
            | Self::EmptyFixtureCoverage { .. }
            | Self::ExpectedRefusalAdmitted { .. }
            | Self::UnexpectedOutputView { .. }
            | Self::AliasOrderDependenceDetected { .. }
            | Self::PackumentPortabilityViolation { .. }
            | Self::DirectPortSingleUseRecoveryMismatch { .. } => None,
        }
    }
}
