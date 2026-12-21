//! Closed-set `ALL` tables, canonical `name()` spellings, nonzero `wire_code()` tags, boundary admissions, and narrowed tier/posture projections for [`super`].

use super::interface::{
    ChainPortScenarioSlot, ChainPortScenarioSlotAdmissionReturn, ChainSubstituteDomain,
    ChainSubstituteDomainAdmissionReturn, ChainSubstituteEndpointHealth,
    ChainSubstituteEndpointHealthAdmissionReturn, ChainSubstituteError,
    ChainSubstituteTransferStage, ChainSubstituteTransferStageAdmissionReturn,
    InternalSubstituteAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    domain: ChainSubstituteDomain,
    name: &str,
    get_name: fn(T) -> &'static str,
) -> InternalSubstituteAdmissionReturn<T> {
    for &item in all {
        if get_name(item) == name {
            return Ok(item);
        }
    }
    Err(ChainSubstituteError::UnknownIdentifierName { domain })
}

impl ChainSubstituteDomain {
    /// All six domain variants in strictly ascending derived `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::EndpointHealthMode,
        Self::TransferLifecycleStage,
        Self::ScenarioSlot,
        Self::VerificationProfile,
        Self::LedgerTable,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "substitute_domain",
            Self::EndpointHealthMode => "endpoint_health_mode",
            Self::TransferLifecycleStage => "transfer_lifecycle_stage",
            Self::ScenarioSlot => "port_contract_scenario_slot",
            Self::VerificationProfile => "port_contract_verification_profile",
            Self::LedgerTable => "substitute_ledger_table",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::EndpointHealthMode => 2_u8,
            Self::TransferLifecycleStage => 3_u8,
            Self::ScenarioSlot => 4_u8,
            Self::VerificationProfile => 5_u8,
            Self::LedgerTable => 6_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainSubstituteDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::Domain, name, Self::name)
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainSubstituteDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::EndpointHealthMode),
            3_u8 => Ok(Self::TransferLifecycleStage),
            4_u8 => Ok(Self::ScenarioSlot),
            5_u8 => Ok(Self::VerificationProfile),
            6_u8 => Ok(Self::LedgerTable),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainSubstituteDomain {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainSubstituteDomain {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainSubstituteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainSubstituteEndpointHealth {
    /// All seven endpoint-health variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::HealthyCanonical,
        Self::PreFoldFaultInjected,
        Self::TransportUnavailable,
        Self::LaggingBehindHead,
        Self::StalledHeadReference,
        Self::DivergentViewOverlay,
        Self::QuorumFaultInjected,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HealthyCanonical => "healthy_canonical",
            Self::PreFoldFaultInjected => "pre_fold_fault_injected",
            Self::TransportUnavailable => "transport_unavailable",
            Self::LaggingBehindHead => "lagging_behind_head",
            Self::StalledHeadReference => "stalled_head_reference",
            Self::DivergentViewOverlay => "divergent_view_overlay",
            Self::QuorumFaultInjected => "quorum_fault_injected",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HealthyCanonical => 1_u8,
            Self::PreFoldFaultInjected => 2_u8,
            Self::TransportUnavailable => 3_u8,
            Self::LaggingBehindHead => 4_u8,
            Self::StalledHeadReference => 5_u8,
            Self::DivergentViewOverlay => 6_u8,
            Self::QuorumFaultInjected => 7_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainSubstituteEndpointHealthAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            ChainSubstituteDomain::EndpointHealthMode,
            name,
            Self::name,
        )
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainSubstituteEndpointHealthAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::HealthyCanonical),
            2_u8 => Ok(Self::PreFoldFaultInjected),
            3_u8 => Ok(Self::TransportUnavailable),
            4_u8 => Ok(Self::LaggingBehindHead),
            5_u8 => Ok(Self::StalledHeadReference),
            6_u8 => Ok(Self::DivergentViewOverlay),
            7_u8 => Ok(Self::QuorumFaultInjected),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::EndpointHealthMode,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainSubstituteEndpointHealth {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainSubstituteEndpointHealthAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainSubstituteEndpointHealth {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainSubstituteEndpointHealthAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainSubstituteTransferStage {
    /// All four `EC-08` transfer lifecycle stages in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ActiveHolderAuthorized,
        Self::ObservedPreHardStop,
        Self::FinalizedAtHardDestroy,
        Self::RolledBackByPreHardReorg,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ActiveHolderAuthorized => "active_holder_authorized",
            Self::ObservedPreHardStop => "observed_pre_hard_stop",
            Self::FinalizedAtHardDestroy => "finalized_at_hard_destroy",
            Self::RolledBackByPreHardReorg => "rolled_back_by_pre_hard_reorg",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ActiveHolderAuthorized => 1_u8,
            Self::ObservedPreHardStop => 2_u8,
            Self::FinalizedAtHardDestroy => 3_u8,
            Self::RolledBackByPreHardReorg => 4_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainSubstituteTransferStageAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            ChainSubstituteDomain::TransferLifecycleStage,
            name,
            Self::name,
        )
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainSubstituteTransferStageAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ActiveHolderAuthorized),
            2_u8 => Ok(Self::ObservedPreHardStop),
            3_u8 => Ok(Self::FinalizedAtHardDestroy),
            4_u8 => Ok(Self::RolledBackByPreHardReorg),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::TransferLifecycleStage,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainSubstituteTransferStage {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainSubstituteTransferStageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainSubstituteTransferStage {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainSubstituteTransferStageAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainPortScenarioSlot {
    /// All sixteen port-contract scenario slots in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 16] = [
        Self::PreFoldUnreachable,
        Self::PreFoldTlsRejected,
        Self::PreFoldChainIdMismatch,
        Self::PreFoldContractBindingInvalid,
        Self::PreFoldCapabilityPolicy,
        Self::PreFoldQuorumReadiness,
        Self::PostAdmissionTransportFault,
        Self::NarrowedHolderScope,
        Self::IncludedTierPending,
        Self::SoftTierTransferStop,
        Self::HardTierTransferDestroy,
        Self::SettledTierMonotonic,
        Self::PreHardReorgSupersession,
        Self::RevokedDeviceDenial,
        Self::StaleBeyondTauSoftNode,
        Self::DivergentOrInvalidProofNode,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreFoldUnreachable => "pre_fold_unreachable",
            Self::PreFoldTlsRejected => "pre_fold_tls_rejected",
            Self::PreFoldChainIdMismatch => "pre_fold_chain_id_mismatch",
            Self::PreFoldContractBindingInvalid => "pre_fold_contract_binding_invalid",
            Self::PreFoldCapabilityPolicy => "pre_fold_capability_policy",
            Self::PreFoldQuorumReadiness => "pre_fold_quorum_readiness",
            Self::PostAdmissionTransportFault => "post_admission_transport_fault",
            Self::NarrowedHolderScope => "narrowed_holder_scope",
            Self::IncludedTierPending => "included_tier_pending",
            Self::SoftTierTransferStop => "soft_tier_transfer_stop",
            Self::HardTierTransferDestroy => "hard_tier_transfer_destroy",
            Self::SettledTierMonotonic => "settled_tier_monotonic",
            Self::PreHardReorgSupersession => "pre_hard_reorg_supersession",
            Self::RevokedDeviceDenial => "revoked_device_denial",
            Self::StaleBeyondTauSoftNode => "stale_beyond_tau_soft_node",
            Self::DivergentOrInvalidProofNode => "divergent_or_invalid_proof_node",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreFoldUnreachable => 1_u8,
            Self::PreFoldTlsRejected => 2_u8,
            Self::PreFoldChainIdMismatch => 3_u8,
            Self::PreFoldContractBindingInvalid => 4_u8,
            Self::PreFoldCapabilityPolicy => 5_u8,
            Self::PreFoldQuorumReadiness => 6_u8,
            Self::PostAdmissionTransportFault => 7_u8,
            Self::NarrowedHolderScope => 8_u8,
            Self::IncludedTierPending => 9_u8,
            Self::SoftTierTransferStop => 10_u8,
            Self::HardTierTransferDestroy => 11_u8,
            Self::SettledTierMonotonic => 12_u8,
            Self::PreHardReorgSupersession => 13_u8,
            Self::RevokedDeviceDenial => 14_u8,
            Self::StaleBeyondTauSoftNode => 15_u8,
            Self::DivergentOrInvalidProofNode => 16_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainPortScenarioSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            ChainSubstituteDomain::ScenarioSlot,
            name,
            Self::name,
        )
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainPortScenarioSlotAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::PreFoldUnreachable),
            2_u8 => Ok(Self::PreFoldTlsRejected),
            3_u8 => Ok(Self::PreFoldChainIdMismatch),
            4_u8 => Ok(Self::PreFoldContractBindingInvalid),
            5_u8 => Ok(Self::PreFoldCapabilityPolicy),
            6_u8 => Ok(Self::PreFoldQuorumReadiness),
            7_u8 => Ok(Self::PostAdmissionTransportFault),
            8_u8 => Ok(Self::NarrowedHolderScope),
            9_u8 => Ok(Self::IncludedTierPending),
            10_u8 => Ok(Self::SoftTierTransferStop),
            11_u8 => Ok(Self::HardTierTransferDestroy),
            12_u8 => Ok(Self::SettledTierMonotonic),
            13_u8 => Ok(Self::PreHardReorgSupersession),
            14_u8 => Ok(Self::RevokedDeviceDenial),
            15_u8 => Ok(Self::StaleBeyondTauSoftNode),
            16_u8 => Ok(Self::DivergentOrInvalidProofNode),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::ScenarioSlot,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainPortScenarioSlot {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainPortScenarioSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainPortScenarioSlot {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainPortScenarioSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
