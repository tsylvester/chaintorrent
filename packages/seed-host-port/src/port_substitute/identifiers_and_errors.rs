//! Closed-set identifier implementations, secret-free `Debug` and `Display` formatting, `std::error::Error::source` delegation, and mutex poisoning recovery for [`super`].

use std::fmt::{Display, Formatter};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::interface::{
    SeedHostChallengeSimulationMode, SeedHostChallengeSimulationModeAdmissionReturn,
    SeedHostPortContractCheck, SeedHostPortContractCheckAdmissionReturn,
    SeedHostPortContractProfile, SeedHostPortContractProfileAdmissionReturn,
    SeedHostSubstituteDomain, SeedHostSubstituteDomainAdmissionReturn,
    SeedHostSubstituteSetupError, SeedHostSubstituteState, SeedHostSubstituteStateAdmissionReturn,
};

pub(super) fn lock_state<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SeedHostSubstituteDomain {
    /// Complete ordered array of all closed [`SeedHostSubstituteDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::ServiceState,
        Self::ChallengeMode,
        Self::ExecutionProfile,
        Self::ContractCheck,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this domain variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::ChallengeMode => "challenge_mode",
            Self::ExecutionProfile => "execution_profile",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this domain variant (`0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ServiceState => 2_u8,
            Self::ChallengeMode => 3_u8,
            Self::ExecutionProfile => 4_u8,
            Self::ContractCheck => 5_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`SeedHostSubstituteDomain`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SeedHostSubstituteDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`SeedHostSubstituteDomain`], failing closed on `0_u8` or unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostSubstituteDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl Display for SeedHostSubstituteDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostSubstituteDomain {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: &str) -> SeedHostSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostSubstituteDomain {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: u8) -> SeedHostSubstituteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostSubstituteState {
    /// Complete ordered array of all closed [`SeedHostSubstituteState`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Healthy,
        Self::PreEffectUnavailable,
        Self::PreEffectValueRejected,
        Self::AmbiguousInFlightAfterLeaseGrant,
        Self::PostSettlementResponseDropped,
        Self::ObservedNoEffectRefusal,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this substitute state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreEffectUnavailable => "pre_effect_unavailable",
            Self::PreEffectValueRejected => "pre_effect_value_rejected",
            Self::AmbiguousInFlightAfterLeaseGrant => "ambiguous_in_flight_after_lease_grant",
            Self::PostSettlementResponseDropped => "post_settlement_response_dropped",
            Self::ObservedNoEffectRefusal => "observed_no_effect_refusal",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this substitute state (`0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Healthy => 1_u8,
            Self::PreEffectUnavailable => 2_u8,
            Self::PreEffectValueRejected => 3_u8,
            Self::AmbiguousInFlightAfterLeaseGrant => 4_u8,
            Self::PostSettlementResponseDropped => 5_u8,
            Self::ObservedNoEffectRefusal => 6_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`SeedHostSubstituteState`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SeedHostSubstituteStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain: SeedHostSubstituteDomain::ServiceState,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`SeedHostSubstituteState`], failing closed on `0_u8` or unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostSubstituteStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain: SeedHostSubstituteDomain::ServiceState,
            wire_code,
        })
    }
}

impl Display for SeedHostSubstituteState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostSubstituteState {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: &str) -> SeedHostSubstituteStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostSubstituteState {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: u8) -> SeedHostSubstituteStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostChallengeSimulationMode {
    /// Complete ordered array of all closed [`SeedHostChallengeSimulationMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::AuthenticCustody,
        Self::FalsePossessionMissingBytes,
        Self::UnmappedExternalLocator,
        Self::MismatchedAuditRelation,
        Self::CorruptedMerklePathOrLeaf,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this challenge simulation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthenticCustody => "authentic_custody",
            Self::FalsePossessionMissingBytes => "false_possession_missing_bytes",
            Self::UnmappedExternalLocator => "unmapped_external_locator",
            Self::MismatchedAuditRelation => "mismatched_audit_relation",
            Self::CorruptedMerklePathOrLeaf => "corrupted_merkle_path_or_leaf",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this challenge simulation mode (`0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AuthenticCustody => 1_u8,
            Self::FalsePossessionMissingBytes => 2_u8,
            Self::UnmappedExternalLocator => 3_u8,
            Self::MismatchedAuditRelation => 4_u8,
            Self::CorruptedMerklePathOrLeaf => 5_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`SeedHostChallengeSimulationMode`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SeedHostChallengeSimulationModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain: SeedHostSubstituteDomain::ChallengeMode,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`SeedHostChallengeSimulationMode`], failing closed on `0_u8` or unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostChallengeSimulationModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain: SeedHostSubstituteDomain::ChallengeMode,
            wire_code,
        })
    }
}

impl Display for SeedHostChallengeSimulationMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostChallengeSimulationMode {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: &str) -> SeedHostChallengeSimulationModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostChallengeSimulationMode {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: u8) -> SeedHostChallengeSimulationModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostPortContractProfile {
    /// Complete ordered array of both closed [`SeedHostPortContractProfile`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::DeterministicPackageCheck,
        Self::LiveServiceVerification,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this execution profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicPackageCheck => "deterministic_package_check",
            Self::LiveServiceVerification => "live_service_verification",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this execution profile (`0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeterministicPackageCheck => 1_u8,
            Self::LiveServiceVerification => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`SeedHostPortContractProfile`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SeedHostPortContractProfileAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain: SeedHostSubstituteDomain::ExecutionProfile,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`SeedHostPortContractProfile`], failing closed on `0_u8` or unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostPortContractProfileAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain: SeedHostSubstituteDomain::ExecutionProfile,
            wire_code,
        })
    }
}

impl Display for SeedHostPortContractProfile {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostPortContractProfile {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: &str) -> SeedHostPortContractProfileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostPortContractProfile {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: u8) -> SeedHostPortContractProfileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SeedHostPortContractCheck {
    /// Complete ordered array of all seven closed [`SeedHostPortContractCheck`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::BaselineProducerAndConsumerContracts,
        Self::MultiHomedRootSharingAndMonotonicObligatedRetention,
        Self::VoluntaryLruEvictionAndOverQuotaRefusal,
        Self::CompensableSagaVisibilityAndArchiveParity,
        Self::OptionC1StreamingMerkleCustodyChallenges,
        Self::MonotonicFencingLiveLeaseAndKeyPayloadMismatch,
        Self::LapsedLeaseReconciliationAndCrashContinuity,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaselineProducerAndConsumerContracts => {
                "baseline_producer_and_consumer_contracts"
            }
            Self::MultiHomedRootSharingAndMonotonicObligatedRetention => {
                "multi_homed_root_sharing_and_monotonic_obligated_retention"
            }
            Self::VoluntaryLruEvictionAndOverQuotaRefusal => {
                "voluntary_lru_eviction_and_over_quota_refusal"
            }
            Self::CompensableSagaVisibilityAndArchiveParity => {
                "compensable_saga_visibility_and_archive_parity"
            }
            Self::OptionC1StreamingMerkleCustodyChallenges => {
                "option_c1_streaming_merkle_custody_challenges"
            }
            Self::MonotonicFencingLiveLeaseAndKeyPayloadMismatch => {
                "monotonic_fencing_live_lease_and_key_payload_mismatch"
            }
            Self::LapsedLeaseReconciliationAndCrashContinuity => {
                "lapsed_lease_reconciliation_and_crash_continuity"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this contract check (`0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BaselineProducerAndConsumerContracts => 1_u8,
            Self::MultiHomedRootSharingAndMonotonicObligatedRetention => 2_u8,
            Self::VoluntaryLruEvictionAndOverQuotaRefusal => 3_u8,
            Self::CompensableSagaVisibilityAndArchiveParity => 4_u8,
            Self::OptionC1StreamingMerkleCustodyChallenges => 5_u8,
            Self::MonotonicFencingLiveLeaseAndKeyPayloadMismatch => 6_u8,
            Self::LapsedLeaseReconciliationAndCrashContinuity => 7_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`SeedHostPortContractCheck`], failing closed on unrecognized input.
    pub fn try_from_name(name: &str) -> SeedHostPortContractCheckAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain: SeedHostSubstituteDomain::ContractCheck,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`SeedHostPortContractCheck`], failing closed on `0_u8` or unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> SeedHostPortContractCheckAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain: SeedHostSubstituteDomain::ContractCheck,
            wire_code,
        })
    }
}

impl Display for SeedHostPortContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for SeedHostPortContractCheck {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: &str) -> SeedHostPortContractCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SeedHostPortContractCheck {
    type Error = SeedHostSubstituteSetupError;

    fn try_from(value: u8) -> SeedHostPortContractCheckAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
