//! Stage plan-parameter constructors and validators, operation slot projections, static metadata identifiers, and static member declaration verification for [`super`].

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainWordLayout,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_plan_and_decl::{
    ChainFormsCrashRepetition, ChainFormsDeclaration, ChainFormsDeclarationValidateReturn,
    ChainFormsDeclarationValidatedSuccessReturn, ChainFormsEffectPosture,
    ChainFormsInnerSelections, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
    ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainFormsPlanParamsValidateReturn,
    ChainFormsPlanParamsValidatedSuccessReturn, ChainIdentityInputForms,
};

/// Canonical static member declaration for Stage-1 classical-launch `Base` `evm` (`ChainFormsIdentifier::Evm`).
pub const EVM_CHAIN_FORMS_DECLARATION: ChainFormsDeclaration = ChainFormsDeclaration {
    identifier: ChainFormsIdentifier::Evm,
    word_layout: ChainWordLayout::EvmWords256,
    identity_form: ChainIdentityFormDescriptor::EvmBytes20,
    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
    caip2_namespace: Caip2ChainNamespace::Eip155,
    required_replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
    rotation_authority_schemes: &[SignatureSchemeId::MlDsa87],
    accepted_operations: &[
        ChainFormsOperationKind::DerivePrincipal,
        ChainFormsOperationKind::EncodeStatementTranscript,
        ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        ChainFormsOperationKind::AssembleSignedIntent,
        ChainFormsOperationKind::ExtractSignedIntentTranscript,
    ],
    accepted_capability_choices: &[
        AlgebraicCapabilityChoice::ModuleLweCat5,
        AlgebraicCapabilityChoice::Bls12_381,
        AlgebraicCapabilityChoice::Bn254,
        AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        AlgebraicCapabilityChoice::ModuleLweCat3,
    ],
    accepted_compatibility_statement_forms: &[
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        CompatibilityStatementFormDescriptor::HybridDualCombiner,
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
    ],
    accepted_handshake_commitment_forms: &[
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
    ],
    accepted_pq_anchor_forms: &[PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor],
    accepted_did_anchor_forms: &[DidDocumentAnchorFormDescriptor::OnChainJcsDigest],
    accepted_asset_root_schemes: &[
        CommitmentSchemeId::CtMerkle512_4kV1,
        CommitmentSchemeId::Blake3Bao1k,
    ],
    accepted_delivery_statement_forms: &[
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
    ],
    accepted_delivery_transcript_forms: &[
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
    ],
    accepted_pop_statement_forms: &[
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        PopStatementFormDescriptor::SchnorrBls12_381Pop,
        PopStatementFormDescriptor::SchnorrBn254Pop,
        PopStatementFormDescriptor::AlternativeDDualPop,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ],
    accepted_pop_transcript_forms: &[
        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
        ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
        ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
    ],
    accepted_intent_signer_schemes: &[
        SignatureSchemeId::MlDsa87,
        SignatureSchemeId::MlDsa65,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
        SignatureSchemeId::EcdsaP256,
        SignatureSchemeId::EcdsaP384,
    ],
    accepted_intent_transcript_forms: &[ChainIntentTranscriptFormDescriptor::EvmEip712],
    accepted_signed_intent_forms: &[SignedIntentFormDescriptor::EvmEip712],
    accepted_claim_voucher_forms: &[ClaimVoucherFormDescriptor::BaseDualSigned],
    effect_posture: ChainFormsEffectPosture::PureStatelessTransform,
    crash_repetition: ChainFormsCrashRepetition::PureDeterministicIdempotent,
    inner_selections: ChainFormsInnerSelections::None,
    can_raise_post_admission_refusal: true,
};

/// Canonical static member declaration for Stage-2 post-quantum `Chain_PQ` `pq` (`ChainFormsIdentifier::Pq`).
pub const PQ_CHAIN_FORMS_DECLARATION: ChainFormsDeclaration = ChainFormsDeclaration {
    identifier: ChainFormsIdentifier::Pq,
    word_layout: ChainWordLayout::PqWords512,
    identity_form: ChainIdentityFormDescriptor::PqBytes64Native,
    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    caip2_namespace: Caip2ChainNamespace::ChainPq,
    required_replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
    rotation_authority_schemes: &[SignatureSchemeId::MlDsa87],
    accepted_operations: &[
        ChainFormsOperationKind::DerivePrincipal,
        ChainFormsOperationKind::EncodeStatementTranscript,
        ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        ChainFormsOperationKind::AssembleSignedIntent,
        ChainFormsOperationKind::ExtractSignedIntentTranscript,
    ],
    accepted_capability_choices: &[
        AlgebraicCapabilityChoice::ModuleLweCat5,
        AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        AlgebraicCapabilityChoice::ModuleLweCat3,
    ],
    accepted_compatibility_statement_forms: &[
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        CompatibilityStatementFormDescriptor::HybridDualCombiner,
    ],
    accepted_handshake_commitment_forms: &[],
    accepted_pq_anchor_forms: &[PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor],
    accepted_did_anchor_forms: &[DidDocumentAnchorFormDescriptor::OnChainJcsDigest],
    accepted_asset_root_schemes: &[CommitmentSchemeId::CtMerkle512_4kV1],
    accepted_delivery_statement_forms: &[
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
    ],
    accepted_delivery_transcript_forms: &[
        ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
        ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
    ],
    accepted_pop_statement_forms: &[
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        PopStatementFormDescriptor::AlternativeDDualPop,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ],
    accepted_pop_transcript_forms: &[
        ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
        ChainPopTranscriptFormDescriptor::PqAlternativeDDual,
    ],
    accepted_intent_signer_schemes: &[SignatureSchemeId::MlDsa87],
    accepted_intent_transcript_forms: &[ChainIntentTranscriptFormDescriptor::PqMlDsa87],
    accepted_signed_intent_forms: &[SignedIntentFormDescriptor::PqNativeMlDsa87],
    accepted_claim_voucher_forms: &[ClaimVoucherFormDescriptor::PqPureMlDsa87],
    effect_posture: ChainFormsEffectPosture::PureStatelessTransform,
    crash_repetition: ChainFormsCrashRepetition::PureDeterministicIdempotent,
    inner_selections: ChainFormsInnerSelections::None,
    can_raise_post_admission_refusal: true,
};

impl ChainFormsPlanParams {
    /// Derives coherent stage plan parameters deterministically from `params.identifier` with zero hidden defaults.
    #[must_use]
    pub const fn for_identifier(params: ChainFormsPlanConstructorParams) -> Self {
        let id = params.identifier;
        Self {
            expected_chain_forms: id,
            expected_caip2_namespace: id.caip2_namespace(),
            expected_word_layout: id.word_layout(),
            expected_principal_form: id.principal_form(),
            expected_entitlement_form: id.entitlement_form(),
            release_compatibility_form: params.release_compatibility_form,
            expected_settlement_tier_floor: params.expected_settlement_tier_floor,
            expected_hash_card_form: params.expected_hash_card_form,
            expected_content_terms_form: params.expected_content_terms_form,
            expected_payment_asset_form: params.expected_payment_asset_form,
            expected_claim_voucher_form: id.claim_voucher_form(),
        }
    }

    /// Confirms that all projected namespace, word-layout, principal, entitlement, and voucher fields agree with `self.expected_chain_forms`.
    pub fn validate(&self) -> ChainFormsPlanParamsValidateReturn {
        let id = self.expected_chain_forms;
        if self.expected_caip2_namespace != id.caip2_namespace()
            || self.expected_word_layout != id.word_layout()
            || self.expected_principal_form != id.principal_form()
            || self.expected_entitlement_form != id.entitlement_form()
            || self.expected_claim_voucher_form != id.claim_voucher_form()
        {
            return Err(ChainFormsDeclarationError::InconsistentPlanParams { identifier: id });
        }
        Ok(ChainFormsPlanParamsValidatedSuccessReturn { identifier: id })
    }
}

impl ChainIdentityInputForms {
    /// Projects the [`ChainIdentityFormDescriptor`] selected by this input slot bundle.
    #[must_use]
    pub const fn identity_form(self) -> ChainIdentityFormDescriptor {
        match self {
            Self::EvmBytes20(_) => ChainIdentityFormDescriptor::EvmBytes20,
            Self::PqBytes64Native(_) => ChainIdentityFormDescriptor::PqBytes64Native,
        }
    }

    /// Projects the carried [`ChainWordLayout`] (`BS33`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        match self {
            Self::EvmBytes20(evm) => evm.word_layout,
            Self::PqBytes64Native(pq) => pq.word_layout,
        }
    }

    /// Projects the carried [`HandshakeKeyCommitmentFormDescriptor`], or `None` on `PqBytes64Native`.
    #[must_use]
    pub const fn handshake_commitment_form(self) -> Option<HandshakeKeyCommitmentFormDescriptor> {
        match self {
            Self::EvmBytes20(evm) => Some(evm.handshake_commitment_form),
            Self::PqBytes64Native(_) => None,
        }
    }

    /// Projects the carried [`PqKeyCommitmentFormDescriptor`].
    #[must_use]
    pub const fn pq_anchor_form(self) -> PqKeyCommitmentFormDescriptor {
        match self {
            Self::EvmBytes20(evm) => evm.pq_anchor_form,
            Self::PqBytes64Native(pq) => pq.pq_anchor_form,
        }
    }

    /// Projects the carried [`DidDocumentAnchorFormDescriptor`].
    #[must_use]
    pub const fn did_anchor_form(self) -> DidDocumentAnchorFormDescriptor {
        match self {
            Self::EvmBytes20(evm) => evm.did_anchor_form,
            Self::PqBytes64Native(pq) => pq.did_anchor_form,
        }
    }
}

impl ChainFormsOperationInputForms {
    /// Projects the [`ChainFormsOperationKind`] selected by this input slot bundle.
    #[must_use]
    pub const fn operation_kind(self) -> ChainFormsOperationKind {
        match self {
            Self::DerivePrincipal(_) => ChainFormsOperationKind::DerivePrincipal,
            Self::EncodeStatementTranscript(_) => {
                ChainFormsOperationKind::EncodeStatementTranscript
            }
            Self::EncodeUnsignedIntentTranscript(_) => {
                ChainFormsOperationKind::EncodeUnsignedIntentTranscript
            }
            Self::AssembleSignedIntent(_) => ChainFormsOperationKind::AssembleSignedIntent,
            Self::ExtractSignedIntentTranscript(_) => {
                ChainFormsOperationKind::ExtractSignedIntentTranscript
            }
        }
    }
}

impl ChainFormsOperationOutputForms {
    /// Projects the [`ChainFormsOperationKind`] corresponding to this output form descriptor.
    #[must_use]
    pub const fn operation_kind(self) -> ChainFormsOperationKind {
        match self {
            Self::DerivedPrincipal { .. } => ChainFormsOperationKind::DerivePrincipal,
            Self::StatementTranscript(_) => ChainFormsOperationKind::EncodeStatementTranscript,
            Self::UnsignedIntentTranscript(_) => {
                ChainFormsOperationKind::EncodeUnsignedIntentTranscript
            }
            Self::AssembledSignedIntent(_) => ChainFormsOperationKind::AssembleSignedIntent,
            Self::ExtractedIntentTranscript(_) => {
                ChainFormsOperationKind::ExtractSignedIntentTranscript
            }
        }
    }
}

impl ChainFormsEffectPosture {
    /// Complete ordered array of all closed [`ChainFormsEffectPosture`] variants.
    pub const ALL: [Self; 1] = [Self::PureStatelessTransform];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureStatelessTransform => "pure_stateless_transform",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureStatelessTransform => 1,
        }
    }

    /// Reports whether this member performs any irreversible side effect (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::PureStatelessTransform => false,
        }
    }
}

impl ChainFormsCrashRepetition {
    /// Complete ordered array of all closed [`ChainFormsCrashRepetition`] variants.
    pub const ALL: [Self; 1] = [Self::PureDeterministicIdempotent];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureDeterministicIdempotent => "pure_deterministic_idempotent",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureDeterministicIdempotent => 1,
        }
    }
}

impl ChainFormsInnerSelections {
    /// Complete ordered array of all closed [`ChainFormsInnerSelections`] variants.
    pub const ALL: [Self; 1] = [Self::None];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::None => 1,
        }
    }
}

impl ChainFormsDeclaration {
    /// Returns the canonical static member declaration for `identifier`.
    #[must_use]
    pub const fn for_identifier(identifier: ChainFormsIdentifier) -> Self {
        match identifier {
            ChainFormsIdentifier::Evm => EVM_CHAIN_FORMS_DECLARATION,
            ChainFormsIdentifier::Pq => PQ_CHAIN_FORMS_DECLARATION,
        }
    }

    /// Confirms that `self` equals the canonical static member declaration `ChainFormsDeclaration::for_identifier(self.identifier)`.
    pub fn validate(&self) -> ChainFormsDeclarationValidateReturn {
        let canonical = Self::for_identifier(self.identifier);
        if *self != canonical {
            return Err(ChainFormsDeclarationError::InconsistentDeclaration {
                identifier: self.identifier,
            });
        }
        Ok(ChainFormsDeclarationValidatedSuccessReturn {
            identifier: self.identifier,
        })
    }
}
