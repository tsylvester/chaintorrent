//! Closed-set `ALL` tables, spellings, wire codes, and projections for [`ChainPortVerificationProfile`], [`ChainSubstituteTable`], narrowed finality tiers, and endpoint postures in [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::identifiers::admit_by_name;
use super::interface::{
    ChainPortVerificationProfile, ChainPortVerificationProfileAdmissionReturn,
    ChainSubstituteChainAgnosticPosture, ChainSubstituteDomain, ChainSubstituteEndpointHealth,
    ChainSubstituteError, ChainSubstituteTable, ChainSubstituteTableAdmissionReturn,
    HardOrSettledTier, PreHardSettlementTier, SettlementTierFinalitySplit,
};
use super::interface_state::ChainSubstituteActivePosture;

impl ChainPortVerificationProfile {
    /// Both verification profile variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::DeterministicFullMatrix, Self::LiveServiceSubset];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicFullMatrix => "deterministic_full_matrix",
            Self::LiveServiceSubset => "live_service_subset",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeterministicFullMatrix => 1_u8,
            Self::LiveServiceSubset => 2_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainPortVerificationProfileAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            ChainSubstituteDomain::VerificationProfile,
            name,
            Self::name,
        )
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainPortVerificationProfileAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::DeterministicFullMatrix),
            2_u8 => Ok(Self::LiveServiceSubset),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::VerificationProfile,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainPortVerificationProfile {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainPortVerificationProfileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainPortVerificationProfile {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainPortVerificationProfileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainSubstituteTable {
    /// All fifteen bounded ledger-table variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 15] = [
        Self::TierHead,
        Self::CanonicalInspection,
        Self::SupersededReorg,
        Self::EntitlementLifecycle,
        Self::AuthorizationEvaluation,
        Self::AuthorizationBatchPage,
        Self::DeploymentRecord,
        Self::AssetByRoot,
        Self::AliasToRoot,
        Self::EntitlementView,
        Self::GrantRequestPage,
        Self::AccountByPrincipal,
        Self::ProofVerification,
        Self::ArchiveEnvelope,
        Self::ResourceEstimate,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TierHead => "tier_head",
            Self::CanonicalInspection => "canonical_inspection",
            Self::SupersededReorg => "superseded_reorg",
            Self::EntitlementLifecycle => "entitlement_lifecycle",
            Self::AuthorizationEvaluation => "authorization_evaluation",
            Self::AuthorizationBatchPage => "authorization_batch_page",
            Self::DeploymentRecord => "deployment_record",
            Self::AssetByRoot => "asset_by_root",
            Self::AliasToRoot => "alias_to_root",
            Self::EntitlementView => "entitlement_view",
            Self::GrantRequestPage => "grant_request_page",
            Self::AccountByPrincipal => "account_by_principal",
            Self::ProofVerification => "proof_verification",
            Self::ArchiveEnvelope => "archive_envelope",
            Self::ResourceEstimate => "resource_estimate",
        }
    }

    /// Distinct nonzero wire discriminant (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TierHead => 1_u8,
            Self::CanonicalInspection => 2_u8,
            Self::SupersededReorg => 3_u8,
            Self::EntitlementLifecycle => 4_u8,
            Self::AuthorizationEvaluation => 5_u8,
            Self::AuthorizationBatchPage => 6_u8,
            Self::DeploymentRecord => 7_u8,
            Self::AssetByRoot => 8_u8,
            Self::AliasToRoot => 9_u8,
            Self::EntitlementView => 10_u8,
            Self::GrantRequestPage => 11_u8,
            Self::AccountByPrincipal => 12_u8,
            Self::ProofVerification => 13_u8,
            Self::ArchiveEnvelope => 14_u8,
            Self::ResourceEstimate => 15_u8,
        }
    }

    /// Boundary text admission failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> ChainSubstituteTableAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            ChainSubstituteDomain::LedgerTable,
            name,
            Self::name,
        )
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized tags.
    pub const fn try_from_wire_code(wire_code: u8) -> ChainSubstituteTableAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::TierHead),
            2_u8 => Ok(Self::CanonicalInspection),
            3_u8 => Ok(Self::SupersededReorg),
            4_u8 => Ok(Self::EntitlementLifecycle),
            5_u8 => Ok(Self::AuthorizationEvaluation),
            6_u8 => Ok(Self::AuthorizationBatchPage),
            7_u8 => Ok(Self::DeploymentRecord),
            8_u8 => Ok(Self::AssetByRoot),
            9_u8 => Ok(Self::AliasToRoot),
            10_u8 => Ok(Self::EntitlementView),
            11_u8 => Ok(Self::GrantRequestPage),
            12_u8 => Ok(Self::AccountByPrincipal),
            13_u8 => Ok(Self::ProofVerification),
            14_u8 => Ok(Self::ArchiveEnvelope),
            15_u8 => Ok(Self::ResourceEstimate),
            _ => Err(ChainSubstituteError::UnrecognizedWireCode {
                domain: ChainSubstituteDomain::LedgerTable,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainSubstituteTable {
    type Error = ChainSubstituteError;

    fn try_from(value: &str) -> ChainSubstituteTableAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainSubstituteTable {
    type Error = ChainSubstituteError;

    fn try_from(value: u8) -> ChainSubstituteTableAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PreHardSettlementTier {
    /// Both pre-`Hard` reorganizable tiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Included, Self::Soft];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Included => "included",
            Self::Soft => "soft",
        }
    }

    /// Widens back into [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn into_tier(self) -> SettlementTierIdentifier {
        match self {
            Self::Included => SettlementTierIdentifier::Included,
            Self::Soft => SettlementTierIdentifier::Soft,
        }
    }
}

impl HardOrSettledTier {
    /// Both finalized irreversible destruction tiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Hard, Self::Settled];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Settled => "settled",
        }
    }

    /// Widens back into [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn into_tier(self) -> SettlementTierIdentifier {
        match self {
            Self::Hard => SettlementTierIdentifier::Hard,
            Self::Settled => SettlementTierIdentifier::Settled,
        }
    }
}

impl SettlementTierFinalitySplit {
    /// Exhaustively partitions any [`SettlementTierIdentifier`] into pre-`Hard` vs finalized destruction finality (`EC-08`).
    #[must_use]
    pub const fn from_settlement_tier(tier: SettlementTierIdentifier) -> Self {
        match tier {
            SettlementTierIdentifier::Included => Self::PreHard(PreHardSettlementTier::Included),
            SettlementTierIdentifier::Soft => Self::PreHard(PreHardSettlementTier::Soft),
            SettlementTierIdentifier::Hard => Self::Finalized(HardOrSettledTier::Hard),
            SettlementTierIdentifier::Settled => Self::Finalized(HardOrSettledTier::Settled),
        }
    }
}

impl ChainSubstituteChainAgnosticPosture {
    /// Both chain-agnostic postures in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::HealthyCanonical, Self::TransportUnavailable];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HealthyCanonical => "healthy_canonical",
            Self::TransportUnavailable => "transport_unavailable",
        }
    }

    /// Widens losslessly into [`ChainSubstituteActivePosture`].
    #[must_use]
    pub const fn into_active_posture(self) -> ChainSubstituteActivePosture {
        match self {
            Self::HealthyCanonical => ChainSubstituteActivePosture::HealthyCanonical,
            Self::TransportUnavailable => ChainSubstituteActivePosture::TransportUnavailable,
        }
    }
}

impl ChainSubstituteActivePosture {
    /// Bijectively projects the active endpoint posture onto [`ChainSubstituteEndpointHealth`].
    #[must_use]
    pub const fn health_mode(&self) -> ChainSubstituteEndpointHealth {
        match self {
            Self::HealthyCanonical => ChainSubstituteEndpointHealth::HealthyCanonical,
            Self::PreFoldFault { .. } => ChainSubstituteEndpointHealth::PreFoldFaultInjected,
            Self::TransportUnavailable => ChainSubstituteEndpointHealth::TransportUnavailable,
            Self::LaggingBehindHead { .. } => ChainSubstituteEndpointHealth::LaggingBehindHead,
            Self::StalledHeadReference { .. } => {
                ChainSubstituteEndpointHealth::StalledHeadReference
            }
            Self::DivergentOverlay(_) => ChainSubstituteEndpointHealth::DivergentViewOverlay,
            Self::QuorumFault { .. } => ChainSubstituteEndpointHealth::QuorumFaultInjected,
        }
    }
}
