//! Reusable `test-support` `Option`-override builders and standalone function mock for [`super`] stage plan parameters, operation slot descriptors, static declarations, and conformance runner types.

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    ChainFormsIdentifier, ChainIntentTranscriptFormDescriptor, ChainWordLayout,
};
use super::interface_plan_and_decl::{
    ChainAssembleIntentInputForms, ChainExtractIntentInputForms, ChainFormsPlanConstructorParams,
    ChainFormsPlanParams, ChainFormsPlanParamsValidatedSuccessReturn,
    ChainIntentSignerCommitmentForm, ChainUnsignedIntentInputForms, ContentTermsFormExpectation,
    DeliveryStatementInputForms, DeploymentAllocationSlotExpectation, EvmIdentityInputForms,
    HashCardFormExpectation, PaymentAssetFormExpectation, PqIdentityInputForms,
    RecipientPopInputForms,
};

/// Optional field overrides for [`build_chain_forms_plan_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsPlanConstructorParamsOverrides {
    pub identifier: Option<ChainFormsIdentifier>,
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    pub expected_settlement_tier_floor: Option<SettlementTierIdentifier>,
    pub expected_hash_card_form: Option<HashCardFormExpectation>,
    pub expected_content_terms_form: Option<ContentTermsFormExpectation>,
    pub expected_payment_asset_form: Option<PaymentAssetFormExpectation>,
}

/// Builds valid [`ChainFormsPlanConstructorParams`].
pub fn build_chain_forms_plan_constructor_params(
    overrides: ChainFormsPlanConstructorParamsOverrides,
) -> ChainFormsPlanConstructorParams {
    ChainFormsPlanConstructorParams {
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm),
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        expected_settlement_tier_floor: overrides
            .expected_settlement_tier_floor
            .unwrap_or(SettlementTierIdentifier::Soft),
        expected_hash_card_form: overrides
            .expected_hash_card_form
            .unwrap_or(HashCardFormExpectation::Unconstrained),
        expected_content_terms_form: overrides
            .expected_content_terms_form
            .unwrap_or(ContentTermsFormExpectation::Unconstrained),
        expected_payment_asset_form: overrides
            .expected_payment_asset_form
            .unwrap_or(PaymentAssetFormExpectation::Unconstrained),
    }
}

/// Optional field overrides for [`build_chain_forms_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsPlanParamsOverrides {
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub expected_caip2_namespace: Option<Caip2ChainNamespace>,
    pub expected_word_layout: Option<ChainWordLayout>,
    pub expected_principal_form: Option<PrincipalIdFormDescriptor>,
    pub expected_entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    pub expected_settlement_tier_floor: Option<SettlementTierIdentifier>,
    pub expected_hash_card_form: Option<HashCardFormExpectation>,
    pub expected_content_terms_form: Option<ContentTermsFormExpectation>,
    pub expected_payment_asset_form: Option<PaymentAssetFormExpectation>,
    pub expected_claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

/// Builds valid [`ChainFormsPlanParams`], projecting coherent chain fields from `expected_chain_forms` unless explicitly overridden.
pub fn build_chain_forms_plan_params(
    overrides: ChainFormsPlanParamsOverrides,
) -> ChainFormsPlanParams {
    let id = overrides
        .expected_chain_forms
        .unwrap_or(ChainFormsIdentifier::Evm);
    let base = ChainFormsPlanParams::for_identifier(build_chain_forms_plan_constructor_params(
        ChainFormsPlanConstructorParamsOverrides {
            identifier: Some(id),
            release_compatibility_form: overrides.release_compatibility_form,
            expected_settlement_tier_floor: overrides.expected_settlement_tier_floor,
            expected_hash_card_form: overrides.expected_hash_card_form,
            expected_content_terms_form: overrides.expected_content_terms_form,
            expected_payment_asset_form: overrides.expected_payment_asset_form,
        },
    ));
    ChainFormsPlanParams {
        expected_chain_forms: id,
        expected_caip2_namespace: overrides
            .expected_caip2_namespace
            .unwrap_or(base.expected_caip2_namespace),
        expected_word_layout: overrides
            .expected_word_layout
            .unwrap_or(base.expected_word_layout),
        expected_principal_form: overrides
            .expected_principal_form
            .unwrap_or(base.expected_principal_form),
        expected_entitlement_form: overrides
            .expected_entitlement_form
            .unwrap_or(base.expected_entitlement_form),
        release_compatibility_form: base.release_compatibility_form,
        expected_settlement_tier_floor: base.expected_settlement_tier_floor,
        expected_hash_card_form: base.expected_hash_card_form,
        expected_content_terms_form: base.expected_content_terms_form,
        expected_payment_asset_form: base.expected_payment_asset_form,
        expected_claim_voucher_form: overrides
            .expected_claim_voucher_form
            .unwrap_or(base.expected_claim_voucher_form),
    }
}

/// Optional field overrides for [`build_chain_forms_plan_params_validated_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsPlanParamsValidatedSuccessReturnOverrides {
    pub identifier: Option<ChainFormsIdentifier>,
}

/// Builds a [`ChainFormsPlanParamsValidatedSuccessReturn`].
pub fn build_chain_forms_plan_params_validated_success_return(
    overrides: ChainFormsPlanParamsValidatedSuccessReturnOverrides,
) -> ChainFormsPlanParamsValidatedSuccessReturn {
    ChainFormsPlanParamsValidatedSuccessReturn {
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm),
    }
}

/// Optional field overrides for [`build_evm_identity_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvmIdentityInputFormsOverrides {
    pub word_layout: Option<ChainWordLayout>,
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
}

/// Builds valid [`EvmIdentityInputForms`].
pub fn build_evm_identity_input_forms(
    overrides: EvmIdentityInputFormsOverrides,
) -> EvmIdentityInputForms {
    EvmIdentityInputForms {
        word_layout: overrides
            .word_layout
            .unwrap_or(ChainWordLayout::EvmWords256),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_anchor_form: overrides
            .did_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
    }
}

/// Optional field overrides for [`build_pq_identity_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PqIdentityInputFormsOverrides {
    pub word_layout: Option<ChainWordLayout>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub did_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
}

/// Builds valid [`PqIdentityInputForms`].
pub fn build_pq_identity_input_forms(
    overrides: PqIdentityInputFormsOverrides,
) -> PqIdentityInputForms {
    PqIdentityInputForms {
        word_layout: overrides.word_layout.unwrap_or(ChainWordLayout::PqWords512),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_anchor_form: overrides
            .did_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
    }
}

/// Optional field overrides for [`build_delivery_statement_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStatementInputFormsOverrides {
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    pub verifier_form: Option<VerifierForm>,
    pub credential_form: Option<CredentialForm>,
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    pub purpose: Option<DeliveryPurpose>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub entitlement_contract_form: Option<PrincipalIdFormDescriptor>,
    pub author_principal_form: Option<PrincipalIdFormDescriptor>,
    pub recipient_principal_form: Option<PrincipalIdFormDescriptor>,
    pub source_entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub target_entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub old_interval_form: Option<IntervalIndexFormDescriptor>,
    pub new_interval_form: Option<IntervalIndexFormDescriptor>,
    pub asset_root_form: Option<MerkleRootForm>,
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    pub recipient_pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    pub settlement_tier: Option<SettlementTierIdentifier>,
    pub hash_card_form: Option<HashCardFormExpectation>,
    pub content_terms_form: Option<ContentTermsFormExpectation>,
    pub payment_asset_form: Option<PaymentAssetFormExpectation>,
}

/// Builds valid [`DeliveryStatementInputForms`].
pub fn build_delivery_statement_input_forms(
    overrides: DeliveryStatementInputFormsOverrides,
) -> DeliveryStatementInputForms {
    let statement_form = overrides
        .statement_form
        .unwrap_or(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint);
    let layout = overrides
        .word_layout
        .unwrap_or(ChainWordLayout::EvmWords256);
    let chain_id = layout.chain_forms_identifier();
    let default_principal = chain_id.principal_form();
    let default_entitlement = chain_id.entitlement_form();
    DeliveryStatementInputForms {
        statement_form,
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| statement_form.verifier_form()),
        credential_form: overrides
            .credential_form
            .unwrap_or_else(|| statement_form.credential_form()),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or_else(|| statement_form.envelope_algebra()),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        compatibility_statement_form: overrides.compatibility_statement_form.unwrap_or_else(|| {
            CompatibilityStatementFormDescriptor::from_capability_choice(
                statement_form.capability_choice(),
            )
        }),
        word_layout: layout,
        entitlement_contract_form: overrides
            .entitlement_contract_form
            .unwrap_or(default_principal),
        author_principal_form: overrides.author_principal_form.unwrap_or(default_principal),
        recipient_principal_form: overrides
            .recipient_principal_form
            .unwrap_or(default_principal),
        source_entitlement_form: overrides
            .source_entitlement_form
            .unwrap_or(default_entitlement),
        target_entitlement_form: overrides
            .target_entitlement_form
            .unwrap_or(default_entitlement),
        old_interval_form: overrides
            .old_interval_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
        new_interval_form: overrides
            .new_interval_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
        asset_root_form: overrides
            .asset_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        recipient_pq_anchor_form: overrides
            .recipient_pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(HashCardFormExpectation::Unconstrained),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormExpectation::Unconstrained),
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or(PaymentAssetFormExpectation::Unconstrained),
    }
}

/// Optional field overrides for [`build_recipient_pop_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecipientPopInputFormsOverrides {
    pub pop_form: Option<PopStatementFormDescriptor>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub pq_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
}

/// Builds valid [`RecipientPopInputForms`].
pub fn build_recipient_pop_input_forms(
    overrides: RecipientPopInputFormsOverrides,
) -> RecipientPopInputForms {
    let layout = overrides
        .word_layout
        .unwrap_or(ChainWordLayout::EvmWords256);
    let pop_form = overrides.pop_form.unwrap_or(match layout {
        ChainWordLayout::EvmWords256 => PopStatementFormDescriptor::SchnorrBls12_381Pop,
        ChainWordLayout::PqWords512 => PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    });
    let default_compat = pop_form.envelope_algebra().capability_choice().map_or(
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        CompatibilityStatementFormDescriptor::from_capability_choice,
    );
    RecipientPopInputForms {
        pop_form,
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(default_compat),
        word_layout: layout,
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| layout.chain_forms_identifier().principal_form()),
        pq_anchor_form: overrides
            .pq_anchor_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
    }
}

/// Optional field overrides for [`build_chain_unsigned_intent_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainUnsignedIntentInputFormsOverrides {
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    pub word_layout: Option<ChainWordLayout>,
    pub target_contract_form: Option<PrincipalIdFormDescriptor>,
    pub acting_identity_form: Option<PrincipalIdFormDescriptor>,
    pub action_kind: Option<IntentActionKind>,
    pub replay_mode: Option<ReplayKeyingModeIdentifier>,
    pub allocation_slot: Option<DeploymentAllocationSlotExpectation>,
    pub hash_card_form: Option<HashCardFormExpectation>,
    pub content_terms_form: Option<ContentTermsFormExpectation>,
    pub payment_asset_form: Option<PaymentAssetFormExpectation>,
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

/// Builds valid [`ChainUnsignedIntentInputForms`].
pub fn build_chain_unsigned_intent_input_forms(
    overrides: ChainUnsignedIntentInputFormsOverrides,
) -> ChainUnsignedIntentInputForms {
    let layout = overrides
        .word_layout
        .unwrap_or(ChainWordLayout::EvmWords256);
    let id = layout.chain_forms_identifier();
    ChainUnsignedIntentInputForms {
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or_else(|| id.caip2_namespace()),
        word_layout: layout,
        target_contract_form: overrides
            .target_contract_form
            .unwrap_or_else(|| id.principal_form()),
        acting_identity_form: overrides
            .acting_identity_form
            .unwrap_or_else(|| id.principal_form()),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        replay_mode: overrides
            .replay_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        allocation_slot: overrides
            .allocation_slot
            .unwrap_or(DeploymentAllocationSlotExpectation::Absent),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(HashCardFormExpectation::Unconstrained),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormExpectation::Unconstrained),
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or(PaymentAssetFormExpectation::Unconstrained),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or_else(|| id.claim_voucher_form()),
    }
}

/// Optional field overrides for [`build_chain_assemble_intent_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainAssembleIntentInputFormsOverrides {
    pub intent_transcript_form: Option<ChainIntentTranscriptFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    pub target_contract_form: Option<PrincipalIdFormDescriptor>,
    pub acting_identity_form: Option<PrincipalIdFormDescriptor>,
    pub action_kind: Option<IntentActionKind>,
    pub signer_scheme: Option<SignatureSchemeId>,
    pub signer_commitment_form: Option<ChainIntentSignerCommitmentForm>,
}

/// Builds valid [`ChainAssembleIntentInputForms`].
pub fn build_chain_assemble_intent_input_forms(
    overrides: ChainAssembleIntentInputFormsOverrides,
) -> ChainAssembleIntentInputForms {
    let transcript_form = overrides
        .intent_transcript_form
        .unwrap_or(ChainIntentTranscriptFormDescriptor::EvmEip712);
    let id = transcript_form.chain_forms_identifier();
    let default_commitment = match id {
        ChainFormsIdentifier::Evm => ChainIntentSignerCommitmentForm::Handshake(
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ),
        ChainFormsIdentifier::Pq => ChainIntentSignerCommitmentForm::PqAnchor(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
    };
    ChainAssembleIntentInputForms {
        intent_transcript_form: transcript_form,
        word_layout: overrides.word_layout.unwrap_or_else(|| id.word_layout()),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or_else(|| id.caip2_namespace()),
        target_contract_form: overrides
            .target_contract_form
            .unwrap_or_else(|| id.principal_form()),
        acting_identity_form: overrides
            .acting_identity_form
            .unwrap_or_else(|| id.principal_form()),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        signer_scheme: overrides
            .signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        signer_commitment_form: overrides
            .signer_commitment_form
            .unwrap_or(default_commitment),
    }
}

/// Optional field overrides for [`build_chain_extract_intent_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainExtractIntentInputFormsOverrides {
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    pub word_layout: Option<ChainWordLayout>,
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
}

/// Builds valid [`ChainExtractIntentInputForms`].
pub fn build_chain_extract_intent_input_forms(
    overrides: ChainExtractIntentInputFormsOverrides,
) -> ChainExtractIntentInputForms {
    let signed_form = overrides
        .signed_intent_form
        .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
    let id = match signed_form {
        SignedIntentFormDescriptor::EvmEip712 => ChainFormsIdentifier::Evm,
        SignedIntentFormDescriptor::PqNativeMlDsa87 => ChainFormsIdentifier::Pq,
    };
    ChainExtractIntentInputForms {
        signed_intent_form: signed_form,
        word_layout: overrides.word_layout.unwrap_or_else(|| id.word_layout()),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or_else(|| id.caip2_namespace()),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| id.principal_form()),
    }
}
