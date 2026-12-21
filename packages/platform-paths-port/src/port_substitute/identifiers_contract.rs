//! Closed-set identifier arrays, canonical spellings, wire codes, boundary admissions, and expected outer-refusal metadata for port-contract enums in [`super`].

use crate::error::{
    PlatformPathsFailedCapability, PlatformPathsRecoveryAction, PreEffectPlatformPathsDisposition,
};

use super::identifiers::admit_name_from_slice;
use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsOuterRefusalScenarioAdmissionReturn,
    PlatformPathsPortContractStage, PlatformPathsPortContractStageAdmissionReturn,
    PlatformPathsPortVerificationMode, PlatformPathsPortVerificationModeAdmissionReturn,
    PlatformPathsSubstituteDomain, PlatformPathsSubstituteError,
};

impl PlatformPathsOuterRefusalScenario {
    /// Complete ordered array of all six [`PlatformPathsOuterRefusalScenario`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::HostPlatformUnsupported,
        Self::PrincipalProfileInaccessible,
        Self::HostEnvironmentRootInvalid,
        Self::CoincidingOrMalformedHostRoots,
        Self::DiscoveryDeadlineElapsed,
        Self::OsDirectoryApiUnavailable,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this outer-refusal scenario.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HostPlatformUnsupported => "host_platform_unsupported",
            Self::PrincipalProfileInaccessible => "principal_profile_inaccessible",
            Self::HostEnvironmentRootInvalid => "host_environment_root_invalid",
            Self::CoincidingOrMalformedHostRoots => "coinciding_or_malformed_host_roots",
            Self::DiscoveryDeadlineElapsed => "discovery_deadline_elapsed",
            Self::OsDirectoryApiUnavailable => "os_directory_api_unavailable",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this outer-refusal scenario.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HostPlatformUnsupported => 1_u8,
            Self::PrincipalProfileInaccessible => 2_u8,
            Self::HostEnvironmentRootInvalid => 3_u8,
            Self::CoincidingOrMalformedHostRoots => 4_u8,
            Self::DiscoveryDeadlineElapsed => 5_u8,
            Self::OsDirectoryApiUnavailable => 6_u8,
        }
    }

    /// Returns the exact narrowed [`PreEffectPlatformPathsDisposition`] expected for this outer-refusal scenario.
    #[must_use]
    pub const fn expected_disposition(self) -> PreEffectPlatformPathsDisposition {
        match self {
            Self::HostPlatformUnsupported
            | Self::PrincipalProfileInaccessible
            | Self::HostEnvironmentRootInvalid
            | Self::CoincidingOrMalformedHostRoots => {
                PreEffectPlatformPathsDisposition::ValueRefusal
            }
            Self::DiscoveryDeadlineElapsed | Self::OsDirectoryApiUnavailable => {
                PreEffectPlatformPathsDisposition::PreEffectFailure
            }
        }
    }

    /// Returns the exact [`PlatformPathsFailedCapability`] expected for this outer-refusal scenario.
    #[must_use]
    pub const fn expected_failed_capability(self) -> PlatformPathsFailedCapability {
        match self {
            Self::HostPlatformUnsupported => {
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
            }
            Self::PrincipalProfileInaccessible => {
                PlatformPathsFailedCapability::HolderPrincipalScope
            }
            Self::HostEnvironmentRootInvalid | Self::CoincidingOrMalformedHostRoots => {
                PlatformPathsFailedCapability::StoreRootDirectoryLayout
            }
            Self::DiscoveryDeadlineElapsed | Self::OsDirectoryApiUnavailable => {
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
            }
        }
    }

    /// Returns the exact [`PlatformPathsRecoveryAction`] expected for this outer-refusal scenario.
    #[must_use]
    pub const fn expected_recovery_action(self) -> PlatformPathsRecoveryAction {
        match self {
            Self::HostPlatformUnsupported => {
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember
            }
            Self::PrincipalProfileInaccessible => {
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
            }
            Self::HostEnvironmentRootInvalid | Self::CoincidingOrMalformedHostRoots => {
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
            }
            Self::DiscoveryDeadlineElapsed | Self::OsDirectoryApiUnavailable => {
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
            }
        }
    }

    /// Admits canonical boundary text into [`PlatformPathsOuterRefusalScenario`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsOuterRefusalScenarioAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::OuterRefusalScenario,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PlatformPathsOuterRefusalScenario`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> PlatformPathsOuterRefusalScenarioAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::HostPlatformUnsupported),
            2_u8 => Ok(Self::PrincipalProfileInaccessible),
            3_u8 => Ok(Self::HostEnvironmentRootInvalid),
            4_u8 => Ok(Self::CoincidingOrMalformedHostRoots),
            5_u8 => Ok(Self::DiscoveryDeadlineElapsed),
            6_u8 => Ok(Self::OsDirectoryApiUnavailable),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::OuterRefusalScenario,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PlatformPathsOuterRefusalScenario {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PlatformPathsOuterRefusalScenarioAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsOuterRefusalScenario {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PlatformPathsOuterRefusalScenarioAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsPortVerificationMode {
    /// Complete ordered array of both [`PlatformPathsPortVerificationMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CompleteDeterministic, Self::LiveHostEnvironment];

    /// Returns the distinct canonical lowercase snake-case spelling for this verification mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompleteDeterministic => "complete_deterministic",
            Self::LiveHostEnvironment => "live_host_environment",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this verification mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CompleteDeterministic => 1_u8,
            Self::LiveHostEnvironment => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`PlatformPathsPortVerificationMode`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsPortVerificationModeAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::PortVerificationMode,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PlatformPathsPortVerificationMode`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> PlatformPathsPortVerificationModeAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::CompleteDeterministic),
            2_u8 => Ok(Self::LiveHostEnvironment),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::PortVerificationMode,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PlatformPathsPortVerificationMode {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PlatformPathsPortVerificationModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsPortVerificationMode {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PlatformPathsPortVerificationModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsPortContractStage {
    /// Complete ordered array of all seven [`PlatformPathsPortContractStage`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::FixtureCompleteness,
        Self::ProducerContract,
        Self::ConsumerContract,
        Self::CrashRepetitionDeterminism,
        Self::PrincipalAndScopeIsolation,
        Self::OuterEdgeRefusalFidelity,
        Self::TransientRetryRecovery,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this port-contract stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixtureCompleteness => "fixture_completeness",
            Self::ProducerContract => "producer_contract",
            Self::ConsumerContract => "consumer_contract",
            Self::CrashRepetitionDeterminism => "crash_repetition_determinism",
            Self::PrincipalAndScopeIsolation => "principal_and_scope_isolation",
            Self::OuterEdgeRefusalFidelity => "outer_edge_refusal_fidelity",
            Self::TransientRetryRecovery => "transient_retry_recovery",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this port-contract stage.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FixtureCompleteness => 1_u8,
            Self::ProducerContract => 2_u8,
            Self::ConsumerContract => 3_u8,
            Self::CrashRepetitionDeterminism => 4_u8,
            Self::PrincipalAndScopeIsolation => 5_u8,
            Self::OuterEdgeRefusalFidelity => 6_u8,
            Self::TransientRetryRecovery => 7_u8,
        }
    }

    /// Admits canonical boundary text into [`PlatformPathsPortContractStage`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> PlatformPathsPortContractStageAdmissionReturn {
        admit_name_from_slice(
            &Self::ALL,
            PlatformPathsSubstituteDomain::PortContractStage,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PlatformPathsPortContractStage`], refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> PlatformPathsPortContractStageAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::FixtureCompleteness),
            2_u8 => Ok(Self::ProducerContract),
            3_u8 => Ok(Self::ConsumerContract),
            4_u8 => Ok(Self::CrashRepetitionDeterminism),
            5_u8 => Ok(Self::PrincipalAndScopeIsolation),
            6_u8 => Ok(Self::OuterEdgeRefusalFidelity),
            7_u8 => Ok(Self::TransientRetryRecovery),
            _ => Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain: PlatformPathsSubstituteDomain::PortContractStage,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PlatformPathsPortContractStage {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: &str) -> PlatformPathsPortContractStageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsPortContractStage {
    type Error = PlatformPathsSubstituteError;

    fn try_from(value: u8) -> PlatformPathsPortContractStageAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
