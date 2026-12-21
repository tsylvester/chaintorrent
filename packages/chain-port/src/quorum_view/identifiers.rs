//! Closed wire-coded identifier tables, boundary admissions, and query/reference/output projections for [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{ChainOperation, ChainOutputSlot};
use crate::ledger_views::{ChainIdentifier, SettlementReference};

use super::interface::{
    QuorumEndpointDisposition, QuorumEndpointDispositionAdmissionReturn, QuorumQueryKind,
    QuorumQueryKindAdmissionReturn, QuorumReadQuery, QuorumReferenceMode,
    QuorumReferenceModeAdmissionReturn, QuorumReferenceSelection, QuorumVerifiedOutput,
    QuorumViewDomain, QuorumViewDomainAdmissionReturn, QuorumViewValidationError,
};

impl QuorumViewDomain {
    /// All closed variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::ReferenceMode,
        Self::QueryKind,
        Self::EndpointDisposition,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "quorum_view_domain",
            Self::ReferenceMode => "quorum_reference_mode",
            Self::QueryKind => "quorum_query_kind",
            Self::EndpointDisposition => "quorum_endpoint_disposition",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ReferenceMode => 2_u8,
            Self::QueryKind => 3_u8,
            Self::EndpointDisposition => 4_u8,
        }
    }

    /// Boundary text admission matching canonical `name()` spellings only.
    pub fn try_from_name(name: &str) -> QuorumViewDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(QuorumViewValidationError::UnknownIdentifierName {
            domain: Self::Domain,
        })
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized discriminants.
    pub const fn try_from_wire_code(wire_code: u8) -> QuorumViewDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::ReferenceMode),
            3_u8 => Ok(Self::QueryKind),
            4_u8 => Ok(Self::EndpointDisposition),
            0_u8 | 5_u8..=u8::MAX => Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for QuorumViewDomain {
    type Error = QuorumViewValidationError;

    fn try_from(value: &str) -> QuorumViewDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for QuorumViewDomain {
    type Error = QuorumViewValidationError;

    fn try_from(value: u8) -> QuorumViewDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl QuorumReferenceMode {
    /// All closed variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::DiscoverCommonHead, Self::PinnedCheckpoint];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DiscoverCommonHead => "discover_common_head",
            Self::PinnedCheckpoint => "pinned_checkpoint",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DiscoverCommonHead => 1_u8,
            Self::PinnedCheckpoint => 2_u8,
        }
    }

    /// Boundary text admission matching canonical `name()` spellings only.
    pub fn try_from_name(name: &str) -> QuorumReferenceModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(QuorumViewValidationError::UnknownIdentifierName {
            domain: QuorumViewDomain::ReferenceMode,
        })
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized discriminants.
    pub const fn try_from_wire_code(wire_code: u8) -> QuorumReferenceModeAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::DiscoverCommonHead),
            2_u8 => Ok(Self::PinnedCheckpoint),
            0_u8 | 3_u8..=u8::MAX => Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::ReferenceMode,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for QuorumReferenceMode {
    type Error = QuorumViewValidationError;

    fn try_from(value: &str) -> QuorumReferenceModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for QuorumReferenceMode {
    type Error = QuorumViewValidationError;

    fn try_from(value: u8) -> QuorumReferenceModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl QuorumQueryKind {
    /// All eleven reference-pinned quorum query kinds in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=11_u8`).
    pub const ALL: [Self; 11] = [
        Self::SettlementHead,
        Self::ReferenceTierInspection,
        Self::SingleAuthorization,
        Self::AuthorizationBatch,
        Self::DeploymentAndLocators,
        Self::AssetSupplyAndParameterSets,
        Self::EntitlementTransitionsAndLocks,
        Self::GrantRequestsBatch,
        Self::AccountAndEnvelopeKeys,
        Self::StateAndEventProofs,
        Self::ArchiveEnvelopeRecovery,
    ];

    /// Total canonical lowercase snake-case identifier spelling matching [`ChainOperation::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_chain_operation().name()
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettlementHead => 1_u8,
            Self::ReferenceTierInspection => 2_u8,
            Self::SingleAuthorization => 3_u8,
            Self::AuthorizationBatch => 4_u8,
            Self::DeploymentAndLocators => 5_u8,
            Self::AssetSupplyAndParameterSets => 6_u8,
            Self::EntitlementTransitionsAndLocks => 7_u8,
            Self::GrantRequestsBatch => 8_u8,
            Self::AccountAndEnvelopeKeys => 9_u8,
            Self::StateAndEventProofs => 10_u8,
            Self::ArchiveEnvelopeRecovery => 11_u8,
        }
    }

    /// Boundary text admission matching canonical `name()` spellings only.
    pub fn try_from_name(name: &str) -> QuorumQueryKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(QuorumViewValidationError::UnknownIdentifierName {
            domain: QuorumViewDomain::QueryKind,
        })
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized discriminants.
    pub const fn try_from_wire_code(wire_code: u8) -> QuorumQueryKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SettlementHead),
            2_u8 => Ok(Self::ReferenceTierInspection),
            3_u8 => Ok(Self::SingleAuthorization),
            4_u8 => Ok(Self::AuthorizationBatch),
            5_u8 => Ok(Self::DeploymentAndLocators),
            6_u8 => Ok(Self::AssetSupplyAndParameterSets),
            7_u8 => Ok(Self::EntitlementTransitionsAndLocks),
            8_u8 => Ok(Self::GrantRequestsBatch),
            9_u8 => Ok(Self::AccountAndEnvelopeKeys),
            10_u8 => Ok(Self::StateAndEventProofs),
            11_u8 => Ok(Self::ArchiveEnvelopeRecovery),
            0_u8 | 12_u8..=u8::MAX => Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::QueryKind,
                wire_code,
            }),
        }
    }

    /// Bijective projection onto the corresponding reference-pinned [`ChainOperation`].
    #[must_use]
    pub const fn into_chain_operation(self) -> ChainOperation {
        match self {
            Self::SettlementHead => ChainOperation::CurrentSettlementReference,
            Self::ReferenceTierInspection => ChainOperation::InspectReferenceTier,
            Self::SingleAuthorization => ChainOperation::EvaluateAuthorization,
            Self::AuthorizationBatch => ChainOperation::EvaluateAuthorizationBatch,
            Self::DeploymentAndLocators => ChainOperation::ReadDeploymentAndLocators,
            Self::AssetSupplyAndParameterSets => ChainOperation::ReadAssetSupplyAndParameterSets,
            Self::EntitlementTransitionsAndLocks => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::GrantRequestsBatch => ChainOperation::ReadGrantRequestsBatch,
            Self::AccountAndEnvelopeKeys => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::StateAndEventProofs => ChainOperation::VerifyStateAndEventProofs,
            Self::ArchiveEnvelopeRecovery => ChainOperation::RecoverArchiveEnvelope,
        }
    }

    /// Admits the eleven reference-pinned [`ChainOperation`] values and refuses pre-fold `ReadServiceDeclaration` and non-quorum `EstimateFeeAndResources`.
    pub const fn from_chain_operation(operation: ChainOperation) -> QuorumQueryKindAdmissionReturn {
        match operation {
            ChainOperation::CurrentSettlementReference => Ok(Self::SettlementHead),
            ChainOperation::InspectReferenceTier => Ok(Self::ReferenceTierInspection),
            ChainOperation::EvaluateAuthorization => Ok(Self::SingleAuthorization),
            ChainOperation::EvaluateAuthorizationBatch => Ok(Self::AuthorizationBatch),
            ChainOperation::ReadDeploymentAndLocators => Ok(Self::DeploymentAndLocators),
            ChainOperation::ReadAssetSupplyAndParameterSets => {
                Ok(Self::AssetSupplyAndParameterSets)
            }
            ChainOperation::ReadEntitlementTransitionsAndLocks => {
                Ok(Self::EntitlementTransitionsAndLocks)
            }
            ChainOperation::ReadGrantRequestsBatch => Ok(Self::GrantRequestsBatch),
            ChainOperation::ReadAccountAndEnvelopeKeys => Ok(Self::AccountAndEnvelopeKeys),
            ChainOperation::VerifyStateAndEventProofs => Ok(Self::StateAndEventProofs),
            ChainOperation::RecoverArchiveEnvelope => Ok(Self::ArchiveEnvelopeRecovery),
            ChainOperation::ReadServiceDeclaration | ChainOperation::EstimateFeeAndResources => {
                Err(QuorumViewValidationError::DisallowedNonQuorumOperation { operation })
            }
        }
    }

    /// Returns `true` when `chain` requires `CT-JMT-512` / `receipts_root_64B` header proofs (`Chain_PQ`) and `self` is one of the eight state, authorization, or archive queries outside `SettlementHead`, `ReferenceTierInspection`, and `StateAndEventProofs`.
    #[must_use]
    pub const fn requires_chain_pq_proof_companion(self, chain: ChainIdentifier) -> bool {
        if !chain.requires_ct_jmt_and_receipt_proofs() {
            return false;
        }
        match self {
            Self::SettlementHead | Self::ReferenceTierInspection | Self::StateAndEventProofs => {
                false
            }
            Self::SingleAuthorization
            | Self::AuthorizationBatch
            | Self::DeploymentAndLocators
            | Self::AssetSupplyAndParameterSets
            | Self::EntitlementTransitionsAndLocks
            | Self::GrantRequestsBatch
            | Self::AccountAndEnvelopeKeys
            | Self::ArchiveEnvelopeRecovery => true,
        }
    }
}

impl TryFrom<&str> for QuorumQueryKind {
    type Error = QuorumViewValidationError;

    fn try_from(value: &str) -> QuorumQueryKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for QuorumQueryKind {
    type Error = QuorumViewValidationError;

    fn try_from(value: u8) -> QuorumQueryKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl QuorumEndpointDisposition {
    /// All closed variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::AgreedAtReference,
        Self::LaggingBehindReference,
        Self::TransportUnreachable,
        Self::SupersededByReorg,
        Self::InvalidHeaderProof,
        Self::DissentingViewAtReference,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AgreedAtReference => "agreed_at_reference",
            Self::LaggingBehindReference => "lagging_behind_reference",
            Self::TransportUnreachable => "transport_unreachable",
            Self::SupersededByReorg => "superseded_by_reorg",
            Self::InvalidHeaderProof => "invalid_header_proof",
            Self::DissentingViewAtReference => "dissenting_view_at_reference",
        }
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AgreedAtReference => 1_u8,
            Self::LaggingBehindReference => 2_u8,
            Self::TransportUnreachable => 3_u8,
            Self::SupersededByReorg => 4_u8,
            Self::InvalidHeaderProof => 5_u8,
            Self::DissentingViewAtReference => 6_u8,
        }
    }

    /// Boundary text admission matching canonical `name()` spellings only.
    pub fn try_from_name(name: &str) -> QuorumEndpointDispositionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(QuorumViewValidationError::UnknownIdentifierName {
            domain: QuorumViewDomain::EndpointDisposition,
        })
    }

    /// Boundary wire-code admission refusing reserved `0_u8` and unrecognized discriminants.
    pub const fn try_from_wire_code(wire_code: u8) -> QuorumEndpointDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AgreedAtReference),
            2_u8 => Ok(Self::LaggingBehindReference),
            3_u8 => Ok(Self::TransportUnreachable),
            4_u8 => Ok(Self::SupersededByReorg),
            5_u8 => Ok(Self::InvalidHeaderProof),
            6_u8 => Ok(Self::DissentingViewAtReference),
            0_u8 | 7_u8..=u8::MAX => Err(QuorumViewValidationError::UnrecognizedWireCode {
                domain: QuorumViewDomain::EndpointDisposition,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for QuorumEndpointDisposition {
    type Error = QuorumViewValidationError;

    fn try_from(value: &str) -> QuorumEndpointDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for QuorumEndpointDisposition {
    type Error = QuorumViewValidationError;

    fn try_from(value: u8) -> QuorumEndpointDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl QuorumReferenceSelection {
    /// Projects the closed [`QuorumReferenceMode`] classifying `self`.
    #[must_use]
    pub const fn mode(&self) -> QuorumReferenceMode {
        match self {
            Self::DiscoverCommonHead { .. } => QuorumReferenceMode::DiscoverCommonHead,
            Self::PinnedCheckpoint { .. } => QuorumReferenceMode::PinnedCheckpoint,
        }
    }

    /// Projects `target_tier` on `DiscoverCommonHead` and `reference.settlement_tier()` on `PinnedCheckpoint`.
    #[must_use]
    pub fn target_tier(&self) -> SettlementTierIdentifier {
        match self {
            Self::DiscoverCommonHead { target_tier } => *target_tier,
            Self::PinnedCheckpoint { reference } => reference.settlement_tier(),
        }
    }

    /// Borrows the caller-pinned [`SettlementReference`] when `self` is `PinnedCheckpoint`, or `None` on `DiscoverCommonHead`.
    #[must_use]
    pub fn pinned_reference(&self) -> Option<&SettlementReference> {
        match self {
            Self::DiscoverCommonHead { .. } => None,
            Self::PinnedCheckpoint { reference } => Some(reference.as_ref()),
        }
    }
}

impl QuorumReadQuery {
    /// Projects the closed [`QuorumQueryKind`] classifying `self`.
    #[must_use]
    pub const fn query_kind(&self) -> QuorumQueryKind {
        match self {
            Self::SettlementHead => QuorumQueryKind::SettlementHead,
            Self::ReferenceTierInspection => QuorumQueryKind::ReferenceTierInspection,
            Self::SingleAuthorization { .. } => QuorumQueryKind::SingleAuthorization,
            Self::AuthorizationBatch { .. } => QuorumQueryKind::AuthorizationBatch,
            Self::DeploymentAndLocators { .. } => QuorumQueryKind::DeploymentAndLocators,
            Self::AssetSupplyAndParameterSets { .. } => {
                QuorumQueryKind::AssetSupplyAndParameterSets
            }
            Self::EntitlementTransitionsAndLocks { .. } => {
                QuorumQueryKind::EntitlementTransitionsAndLocks
            }
            Self::GrantRequestsBatch { .. } => QuorumQueryKind::GrantRequestsBatch,
            Self::AccountAndEnvelopeKeys { .. } => QuorumQueryKind::AccountAndEnvelopeKeys,
            Self::StateAndEventProofs { .. } => QuorumQueryKind::StateAndEventProofs,
            Self::ArchiveEnvelopeRecovery { .. } => QuorumQueryKind::ArchiveEnvelopeRecovery,
        }
    }

    /// Projects the reference-pinned [`ChainOperation`] matching `self`.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.query_kind().into_chain_operation()
    }
}

impl QuorumVerifiedOutput {
    /// Projects the closed [`QuorumQueryKind`] classifying `self`.
    #[must_use]
    pub const fn query_kind(&self) -> QuorumQueryKind {
        match self {
            Self::SettlementHead(_) => QuorumQueryKind::SettlementHead,
            Self::ReferenceTierInspection(_) => QuorumQueryKind::ReferenceTierInspection,
            Self::SingleAuthorization(_) => QuorumQueryKind::SingleAuthorization,
            Self::AuthorizationBatch(_) => QuorumQueryKind::AuthorizationBatch,
            Self::DeploymentAndLocators(_) => QuorumQueryKind::DeploymentAndLocators,
            Self::AssetSupplyAndParameterSets(_) => QuorumQueryKind::AssetSupplyAndParameterSets,
            Self::EntitlementTransitionsAndLocks(_) => {
                QuorumQueryKind::EntitlementTransitionsAndLocks
            }
            Self::GrantRequestsBatch(_) => QuorumQueryKind::GrantRequestsBatch,
            Self::AccountAndEnvelopeKeys(_) => QuorumQueryKind::AccountAndEnvelopeKeys,
            Self::StateAndEventProofs(_) => QuorumQueryKind::StateAndEventProofs,
            Self::ArchiveEnvelopeRecovery(_) => QuorumQueryKind::ArchiveEnvelopeRecovery,
        }
    }

    /// Projects the reference-pinned [`ChainOperation`] matching `self`.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.query_kind().into_chain_operation()
    }

    /// Projects the canonical [`ChainOutputSlot`] matching `self`.
    #[must_use]
    pub const fn output_slot(&self) -> ChainOutputSlot {
        match self {
            Self::SettlementHead(_) => ChainOutputSlot::CurrentReference,
            Self::ReferenceTierInspection(_) => ChainOutputSlot::InspectedReferenceStatus,
            Self::SingleAuthorization(_) => ChainOutputSlot::SingleAuthorizationEvaluation,
            Self::AuthorizationBatch(_) => ChainOutputSlot::PaginatedAuthorizationBatch,
            Self::DeploymentAndLocators(_) => ChainOutputSlot::DeploymentAndLocatorsRecord,
            Self::AssetSupplyAndParameterSets(_) => {
                ChainOutputSlot::AssetSupplyAndParameterSetsRecord
            }
            Self::EntitlementTransitionsAndLocks(_) => {
                ChainOutputSlot::EntitlementTransitionsAndLocksRecord
            }
            Self::GrantRequestsBatch(_) => ChainOutputSlot::PaginatedGrantRequests,
            Self::AccountAndEnvelopeKeys(_) => ChainOutputSlot::AccountAndEnvelopeKeysRecord,
            Self::StateAndEventProofs(_) => ChainOutputSlot::VerifiedStateAndEventProofs,
            Self::ArchiveEnvelopeRecovery(_) => ChainOutputSlot::RecoveredEnvelopeRecord,
        }
    }
}
