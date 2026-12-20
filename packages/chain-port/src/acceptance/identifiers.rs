//! Closed identifier spellings, nonzero `u8` wire codes, and fail-closed boundary admissions for [`ChainAcceptanceDomain`], [`ChainAcceptanceSlot`], and [`ChainSingleUseInspection`].

use super::interface::{
    ChainAcceptanceDomain, ChainAcceptanceDomainAdmissionReturn, ChainAcceptanceSlot,
    ChainAcceptanceSlotAdmissionReturn, ChainCompositionRefusal, ChainSingleUseInspection,
    InternalAcceptanceAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainAcceptanceDomain,
    name: &str,
) -> InternalAcceptanceAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainCompositionRefusal::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainAcceptanceDomain,
    wire_code: u8,
) -> InternalAcceptanceAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainCompositionRefusal::UnknownWireCode { domain, wire_code })
}

impl ChainAcceptanceDomain {
    /// Complete ordered array of all `3` closed [`ChainAcceptanceDomain`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::CheckedSlot, Self::SingleUseInspection];

    /// Total canonical lowercase snake-case spelling for this acceptance domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "acceptance_domain",
            Self::CheckedSlot => "acceptance_slot",
            Self::SingleUseInspection => "single_use_inspection_mode",
        }
    }

    /// Admits boundary text into [`ChainAcceptanceDomain`].
    pub fn try_from_name(name: &str) -> ChainAcceptanceDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::CheckedSlot => 2,
            Self::SingleUseInspection => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainAcceptanceDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainAcceptanceDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for ChainAcceptanceDomain {
    type Error = ChainCompositionRefusal;

    fn try_from(value: &str) -> ChainAcceptanceDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainAcceptanceDomain {
    type Error = ChainCompositionRefusal;

    fn try_from(value: u8) -> ChainAcceptanceDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainAcceptanceSlot {
    /// Complete ordered array of all `31` closed [`ChainAcceptanceSlot`] variants (`1_u8..=31_u8`).
    pub const ALL: [Self; 31] = [
        Self::SelectedChainMember,
        Self::ChainFormsSelection,
        Self::ExecutionScope,
        Self::OutputCustodyMode,
        Self::HolderAccessScope,
        Self::ServiceCapabilities,
        Self::WordLayout,
        Self::PrincipalAddress,
        Self::EntitlementToken,
        Self::SettlementTier,
        Self::AttemptContext,
        Self::AssetRootCommitment,
        Self::DeploymentIdentity,
        Self::DeploymentHashCard,
        Self::PieceGeometry,
        Self::ContentTerms,
        Self::SwarmLocator,
        Self::ParameterSet,
        Self::CompatibilitySuite,
        Self::HandshakeCommitment,
        Self::PostQuantumAnchor,
        Self::DidDocumentAnchor,
        Self::EnvelopeKeyAndPop,
        Self::DeliveryVerifierAndStatement,
        Self::PaymentAsset,
        Self::ProofTransportPacket,
        Self::ArchiveEnvelopeRecovery,
        Self::ResourceEstimationTarget,
        Self::ClaimVoucher,
        Self::TlsTransportProfile,
        Self::SingleUseCustody,
    ];

    /// Total canonical lowercase snake-case spelling (`"selected_chain_member"` through `"single_use_custody"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SelectedChainMember => "selected_chain_member",
            Self::ChainFormsSelection => "chain_forms_selection",
            Self::ExecutionScope => "execution_scope",
            Self::OutputCustodyMode => "output_custody_mode",
            Self::HolderAccessScope => "holder_access_scope",
            Self::ServiceCapabilities => "service_capabilities",
            Self::WordLayout => "word_layout",
            Self::PrincipalAddress => "principal_address",
            Self::EntitlementToken => "entitlement_token",
            Self::SettlementTier => "settlement_tier",
            Self::AttemptContext => "attempt_context",
            Self::AssetRootCommitment => "asset_root_commitment",
            Self::DeploymentIdentity => "deployment_identity",
            Self::DeploymentHashCard => "deployment_hash_card",
            Self::PieceGeometry => "piece_geometry",
            Self::ContentTerms => "content_terms",
            Self::SwarmLocator => "swarm_locator",
            Self::ParameterSet => "parameter_set",
            Self::CompatibilitySuite => "compatibility_suite",
            Self::HandshakeCommitment => "handshake_commitment",
            Self::PostQuantumAnchor => "post_quantum_anchor",
            Self::DidDocumentAnchor => "did_document_anchor",
            Self::EnvelopeKeyAndPop => "envelope_key_and_pop",
            Self::DeliveryVerifierAndStatement => "delivery_verifier_and_statement",
            Self::PaymentAsset => "payment_asset",
            Self::ProofTransportPacket => "proof_transport_packet",
            Self::ArchiveEnvelopeRecovery => "archive_envelope_recovery",
            Self::ResourceEstimationTarget => "resource_estimation_target",
            Self::ClaimVoucher => "claim_voucher",
            Self::TlsTransportProfile => "tls_transport_profile",
            Self::SingleUseCustody => "single_use_custody",
        }
    }

    /// Admits boundary text into [`ChainAcceptanceSlot`].
    pub fn try_from_name(name: &str) -> ChainAcceptanceSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainAcceptanceDomain::CheckedSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=31_u8`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SelectedChainMember => 1,
            Self::ChainFormsSelection => 2,
            Self::ExecutionScope => 3,
            Self::OutputCustodyMode => 4,
            Self::HolderAccessScope => 5,
            Self::ServiceCapabilities => 6,
            Self::WordLayout => 7,
            Self::PrincipalAddress => 8,
            Self::EntitlementToken => 9,
            Self::SettlementTier => 10,
            Self::AttemptContext => 11,
            Self::AssetRootCommitment => 12,
            Self::DeploymentIdentity => 13,
            Self::DeploymentHashCard => 14,
            Self::PieceGeometry => 15,
            Self::ContentTerms => 16,
            Self::SwarmLocator => 17,
            Self::ParameterSet => 18,
            Self::CompatibilitySuite => 19,
            Self::HandshakeCommitment => 20,
            Self::PostQuantumAnchor => 21,
            Self::DidDocumentAnchor => 22,
            Self::EnvelopeKeyAndPop => 23,
            Self::DeliveryVerifierAndStatement => 24,
            Self::PaymentAsset => 25,
            Self::ProofTransportPacket => 26,
            Self::ArchiveEnvelopeRecovery => 27,
            Self::ResourceEstimationTarget => 28,
            Self::ClaimVoucher => 29,
            Self::TlsTransportProfile => 30,
            Self::SingleUseCustody => 31,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainAcceptanceSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainAcceptanceSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainAcceptanceDomain::CheckedSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ChainAcceptanceSlot {
    type Error = ChainCompositionRefusal;

    fn try_from(value: &str) -> ChainAcceptanceSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainAcceptanceSlot {
    type Error = ChainCompositionRefusal;

    fn try_from(value: u8) -> ChainAcceptanceSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainSingleUseInspection {
    /// Total canonical lowercase snake-case inspection-mode spelling (`"fold_declaration_only"` or `"borrowed_receipt_wrapper"`).
    #[must_use]
    pub const fn mode_name(&self) -> &'static str {
        match self {
            Self::FoldDeclarationOnly => "fold_declaration_only",
            Self::BorrowedReceiptWrapper(_) => "borrowed_receipt_wrapper",
        }
    }

    /// Distinct nonzero `u8` inspection-mode wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn mode_wire_code(&self) -> u8 {
        match self {
            Self::FoldDeclarationOnly => 1,
            Self::BorrowedReceiptWrapper(_) => 2,
        }
    }
}
