//! Closed identifier spellings, nonzero `u8` wire codes, and fail-closed boundary admissions for [`ChainFormsAcceptanceDomain`], [`ChainFormsAcceptanceSlot`], and [`ChainFormsSingleUseInspection`].

use super::interface::{
    ChainFormsAcceptanceDomain, ChainFormsAcceptanceDomainAdmissionReturn,
    ChainFormsAcceptanceSlot, ChainFormsAcceptanceSlotAdmissionReturn,
    ChainFormsCompositionRefusal, ChainFormsSingleUseInspection, InternalAcceptanceAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainFormsAcceptanceDomain,
    name: &str,
) -> InternalAcceptanceAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsCompositionRefusal::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainFormsAcceptanceDomain,
    wire_code: u8,
) -> InternalAcceptanceAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainFormsCompositionRefusal::UnknownWireCode { domain, wire_code })
}

impl ChainFormsAcceptanceDomain {
    /// Complete ordered array of all `3` closed [`ChainFormsAcceptanceDomain`] variants (`1_u8..=3_u8`).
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

    /// Admits boundary text into [`ChainFormsAcceptanceDomain`].
    pub fn try_from_name(name: &str) -> ChainFormsAcceptanceDomainAdmissionReturn {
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

    /// Admits a boundary `u8` wire code into [`ChainFormsAcceptanceDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsAcceptanceDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for ChainFormsAcceptanceDomain {
    type Error = ChainFormsCompositionRefusal;

    fn try_from(value: &str) -> ChainFormsAcceptanceDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsAcceptanceDomain {
    type Error = ChainFormsCompositionRefusal;

    fn try_from(value: u8) -> ChainFormsAcceptanceDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsAcceptanceSlot {
    /// Complete ordered array of all `29` closed [`ChainFormsAcceptanceSlot`] variants (`1_u8..=29_u8`).
    pub const ALL: [Self; 29] = [
        Self::MemberDeclaration,
        Self::StagePlanParams,
        Self::IdentityDerivation,
        Self::HandshakeCommitment,
        Self::PostQuantumAnchor,
        Self::DidDocumentAnchor,
        Self::DeliveryStatement,
        Self::RecipientPop,
        Self::CompatibilitySuite,
        Self::ReleaseCompatibilitySet,
        Self::PrincipalAddress,
        Self::EntitlementToken,
        Self::IntervalTransition,
        Self::AssetRootCommitment,
        Self::ParameterSetDigest,
        Self::SettlementTier,
        Self::DeploymentHashCard,
        Self::ContentTerms,
        Self::PaymentAsset,
        Self::Caip2Namespace,
        Self::WordLayout,
        Self::ReplayKeying,
        Self::DeploymentAllocation,
        Self::ClaimVoucher,
        Self::UnsignedIntentTranscript,
        Self::SignerScheme,
        Self::SignerKeyCommitment,
        Self::SignedIntent,
        Self::SingleUseCustody,
    ];

    /// Total canonical lowercase snake-case spelling (`"member_declaration"` through `"single_use_custody"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberDeclaration => "member_declaration",
            Self::StagePlanParams => "stage_plan_params",
            Self::IdentityDerivation => "identity_derivation",
            Self::HandshakeCommitment => "handshake_commitment",
            Self::PostQuantumAnchor => "post_quantum_anchor",
            Self::DidDocumentAnchor => "did_document_anchor",
            Self::DeliveryStatement => "delivery_statement",
            Self::RecipientPop => "recipient_pop",
            Self::CompatibilitySuite => "compatibility_suite",
            Self::ReleaseCompatibilitySet => "release_compatibility_set",
            Self::PrincipalAddress => "principal_address",
            Self::EntitlementToken => "entitlement_token",
            Self::IntervalTransition => "interval_transition",
            Self::AssetRootCommitment => "asset_root_commitment",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::SettlementTier => "settlement_tier",
            Self::DeploymentHashCard => "deployment_hash_card",
            Self::ContentTerms => "content_terms",
            Self::PaymentAsset => "payment_asset",
            Self::Caip2Namespace => "caip2_namespace",
            Self::WordLayout => "word_layout",
            Self::ReplayKeying => "replay_keying",
            Self::DeploymentAllocation => "deployment_allocation",
            Self::ClaimVoucher => "claim_voucher",
            Self::UnsignedIntentTranscript => "unsigned_intent_transcript",
            Self::SignerScheme => "signer_scheme",
            Self::SignerKeyCommitment => "signer_key_commitment",
            Self::SignedIntent => "signed_intent",
            Self::SingleUseCustody => "single_use_custody",
        }
    }

    /// Admits boundary text into [`ChainFormsAcceptanceSlot`].
    pub fn try_from_name(name: &str) -> ChainFormsAcceptanceSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            ChainFormsAcceptanceDomain::CheckedSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=29_u8`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberDeclaration => 1,
            Self::StagePlanParams => 2,
            Self::IdentityDerivation => 3,
            Self::HandshakeCommitment => 4,
            Self::PostQuantumAnchor => 5,
            Self::DidDocumentAnchor => 6,
            Self::DeliveryStatement => 7,
            Self::RecipientPop => 8,
            Self::CompatibilitySuite => 9,
            Self::ReleaseCompatibilitySet => 10,
            Self::PrincipalAddress => 11,
            Self::EntitlementToken => 12,
            Self::IntervalTransition => 13,
            Self::AssetRootCommitment => 14,
            Self::ParameterSetDigest => 15,
            Self::SettlementTier => 16,
            Self::DeploymentHashCard => 17,
            Self::ContentTerms => 18,
            Self::PaymentAsset => 19,
            Self::Caip2Namespace => 20,
            Self::WordLayout => 21,
            Self::ReplayKeying => 22,
            Self::DeploymentAllocation => 23,
            Self::ClaimVoucher => 24,
            Self::UnsignedIntentTranscript => 25,
            Self::SignerScheme => 26,
            Self::SignerKeyCommitment => 27,
            Self::SignedIntent => 28,
            Self::SingleUseCustody => 29,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainFormsAcceptanceSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> ChainFormsAcceptanceSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            ChainFormsAcceptanceDomain::CheckedSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ChainFormsAcceptanceSlot {
    type Error = ChainFormsCompositionRefusal;

    fn try_from(value: &str) -> ChainFormsAcceptanceSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainFormsAcceptanceSlot {
    type Error = ChainFormsCompositionRefusal;

    fn try_from(value: u8) -> ChainFormsAcceptanceSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainFormsSingleUseInspection {
    /// Total canonical lowercase snake-case inspection-mode spelling (`"fold_declaration_only"` or `"receipt_wrapper"`).
    #[must_use]
    pub const fn mode_name(&self) -> &'static str {
        match self {
            Self::FoldDeclarationOnly => "fold_declaration_only",
            Self::ReceiptWrapper(_) => "receipt_wrapper",
        }
    }

    /// Distinct nonzero `u8` inspection-mode wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn mode_wire_code(&self) -> u8 {
        match self {
            Self::FoldDeclarationOnly => 1,
            Self::ReceiptWrapper(_) => 2,
        }
    }
}
