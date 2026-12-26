//! Shared statement-transcript test fixtures and `IChainFormsPort::encode_statement_transcript` delivery-family unit tests (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainFormsPlanParamsOverrides, ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptReceiptParams,
    ChainStatementTranscriptView, ChainWordLayout, DeliveryStatementInputForms,
    RecipientPopInputForms, build_chain_forms_plan_params,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
    ChainFormsRefusalDetail, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    DeliveryStatementTranscriptInput, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptInvocationEnvelope, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptParamsOverrides, EncodeStatementTranscriptPayload, IChainFormsPort,
    RecipientPopTranscriptInput, StatementTranscriptBindingSummary,
    build_encode_statement_transcript_params,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementView,
    PairingCollaboratorBindingView, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, build_compatibility_statement_product,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::{
    DeliveryStatementConstructorParams, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementReceiptParams,
    DeliveryStatementView, VerifierForm, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, ParameterSetDigestFormDescriptor, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, PopStatementFormDescriptor, PopStatementProduct,
    PopStatementProductConstructorParams, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParams, PopStatementView, build_pop_statement_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm,
};

use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

fn evm_principal(fill: u8) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })?)
}

fn evm_entitlement(fill: u8) -> Result<EntitlementId, Box<dyn std::error::Error>> {
    Ok(EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [fill; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        }),
    })?)
}

fn align_compat_common(
    common: &mut CompatibilityStatementCommonContext,
    suite_id: CompatibilitySuiteId,
    credential_form: CredentialForm,
    envelope_algebra: EnvelopeAlgebraIdentifier,
    verifier_form: VerifierForm,
    commitment_scheme: CommitmentSchemeId,
) {
    let cap = credential_form.capability_choice();
    common.suite_id = suite_id;
    common.chain_forms = SuiteChainFormsIdentifier::Evm;
    common.capability_choice = cap;
    common.credential_form = credential_form;
    common.identity_scope = credential_form.identity_scope();
    common.kem_construction = match credential_form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            SuiteKemConstructionIdentifier::C12Mp
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => SuiteKemConstructionIdentifier::Bb1DepthOne,
        CredentialForm::AlternativeDDualEntitlement => {
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
        }
    };
    common.envelope_algebra = envelope_algebra;
    common.envelope_construction = match envelope_algebra {
        EnvelopeAlgebraIdentifier::ModuleLweCat5 | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        }
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 | EnvelopeAlgebraIdentifier::ElGamalBn254 => {
            SuiteEnvelopeConstructionIdentifier::PairingElGamal
        }
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal
        }
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            SuiteEnvelopeConstructionIdentifier::MlweEnvelope
        }
    };
    common.verifier_form = verifier_form;
    common.statement_version = verifier_form.statement_version();
    common.proof_construction = match verifier_form {
        VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::Lnp22VeCat3RegimeB
        | VerifierForm::Lnp22VeCat3RegimeA => SuiteProofConstructionIdentifier::Lnp22Ve,
        VerifierForm::SchnorrG2Direct | VerifierForm::SchnorrBn254G2FirstMessage => {
            SuiteProofConstructionIdentifier::SchnorrFs
        }
        VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA => {
            SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr
        }
    };
    common.kdf = SuiteKdfIdentifier::Kmac256;
    common.commitment_scheme = commitment_scheme;
}

pub(super) fn build_aligned_compat(
    suite_id: CompatibilitySuiteId,
    credential_form: CredentialForm,
    envelope_algebra: EnvelopeAlgebraIdentifier,
    verifier_form: VerifierForm,
    commitment_scheme: CommitmentSchemeId,
) -> Result<CompatibilityStatementProduct, Box<dyn std::error::Error>> {
    let cap = credential_form.capability_choice();
    let compat_form = CompatibilityStatementFormDescriptor::from_capability_choice(cap);
    let base = build_compatibility_statement_product(
        protocol_products::compatibility_suite::CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(compat_form),
            view: None,
        },
    );
    let mut view = base.decode_receipt(CompatibilityStatementReceiptParams {
        accepted_form: compat_form,
    })?;
    let pairing = match cap {
        AlgebraicCapabilityChoice::Bn254 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
        },
        AlgebraicCapabilityChoice::Bls12_381 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
        | AlgebraicCapabilityChoice::ModuleLweCat5
        | AlgebraicCapabilityChoice::ModuleLweCat3 => PairingCollaboratorBindingView {
            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
    };
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(v) => align_compat_common(
            &mut v.common,
            suite_id,
            credential_form,
            envelope_algebra,
            verifier_form,
            commitment_scheme,
        ),
        CompatibilityStatementView::HybridDualCombiner(v)
        | CompatibilityStatementView::ClassicalPairingLaunch(v) => {
            align_compat_common(
                &mut v.common,
                suite_id,
                credential_form,
                envelope_algebra,
                verifier_form,
                commitment_scheme,
            );
            v.pairing_collaborators = pairing;
        }
    }
    Ok(CompatibilityStatementProduct::try_new(
        CompatibilityStatementConstructorParams {
            form_descriptor: compat_form,
            view,
        },
    )?)
}

pub(super) fn build_aligned_delivery_case(
    statement_form: DeliveryStatementFormDescriptor,
    asset_root_form: MerkleRootForm,
    compat_commitment_scheme: CommitmentSchemeId,
) -> Result<
    (
        EncodeStatementTranscriptParams,
        DeliveryStatementTranscriptInput,
    ),
    Box<dyn std::error::Error>,
> {
    let raw = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(statement_form),
        view: None,
    });
    let mut view = raw.decode_receipt(DeliveryStatementReceiptParams {
        accepted_form: statement_form,
    })?;
    let common = match &mut view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => &mut v.common,
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => &mut v.common,
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => &mut v.common,
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => &mut v.common,
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => &mut v.common,
    };
    common.entitlement_contract = evm_principal(0x11)?;
    common.author_principal = evm_principal(0x22)?;
    common.recipient_principal = evm_principal(0x33)?;
    common.source_entitlement = evm_entitlement(0x44)?;
    common.target_entitlement = if common.purpose.requires_distinct_entitlements() {
        evm_entitlement(0x55)?
    } else {
        common.source_entitlement.clone()
    };
    let root_scheme = asset_root_form
        .scheme_id()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    match root_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => root_bytes.fill(0x66_u8),
        CommitmentSchemeId::Blake3Bao1k => root_bytes[..32].fill(0x66_u8),
    }
    common.asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: root_scheme,
        bytes: root_bytes,
    })?;
    let chain_id = common.chain_id;
    let suite_id = common.suite_id.clone();
    let purpose = common.purpose;
    let old_iv = common.old_interval.form_descriptor();
    let new_iv = common.new_interval.form_descriptor();
    let delivery_statement =
        DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
            form_descriptor: statement_form,
            view,
        })?;
    let compatibility_statement = build_aligned_compat(
        suite_id,
        statement_form.credential_form(),
        statement_form.envelope_algebra(),
        statement_form.verifier_form(),
        compat_commitment_scheme,
    )?;
    let expected_transcript_form = ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Evm, statement_form)?,
    );
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        release_compatibility_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let compat_form = compatibility_statement.form_descriptor();
    let params = EncodeStatementTranscriptParams {
        plan_params,
        input_forms: ChainStatementInputForms::DeliveryStatement(DeliveryStatementInputForms {
            statement_form,
            verifier_form: statement_form.verifier_form(),
            credential_form: statement_form.credential_form(),
            envelope_algebra: statement_form.envelope_algebra(),
            purpose,
            compatibility_statement_form: compat_form,
            word_layout: ChainWordLayout::EvmWords256,
            entitlement_contract_form: PrincipalIdFormDescriptor::EvmBytes20,
            author_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            recipient_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            source_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            target_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            old_interval_form: old_iv,
            new_interval_form: new_iv,
            asset_root_form,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            recipient_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            settlement_tier: SettlementTierIdentifier::Soft,
            hash_card_form: chain_forms_port::declaration::HashCardFormExpectation::Unconstrained,
            content_terms_form:
                chain_forms_port::declaration::ContentTermsFormExpectation::Unconstrained,
            payment_asset_form:
                chain_forms_port::declaration::PaymentAssetFormExpectation::Unconstrained,
        }),
        expected_compatibility_form: compat_form,
        expected_transcript_form,
    };
    let input = DeliveryStatementTranscriptInput {
        caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: Caip2ChainNamespace::Eip155,
            chain_id,
        })?,
        compatibility_statement,
        delivery_statement,
    };
    Ok((params, input))
}

pub(super) fn build_aligned_pop_case(
    pop_form: PopStatementFormDescriptor,
) -> Result<
    (EncodeStatementTranscriptParams, RecipientPopTranscriptInput),
    Box<dyn std::error::Error>,
> {
    let raw = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(pop_form),
        view: None,
    });
    let mut view = raw.decode_receipt(PopStatementProductReceiptParams {
        accepted_form: pop_form,
    })?;
    let recipient = evm_principal(0x71)?;
    let suite_id = match &mut view {
        PopStatementView::MlweCat5T1ShortKeyPop(v) | PopStatementView::MlweCat3T1ShortKeyPop(v) => {
            v.recipient_principal = recipient;
            v.suite_id.clone()
        }
        PopStatementView::SchnorrBls12_381Pop(v) => {
            v.recipient_principal = recipient;
            v.suite_id.clone()
        }
        PopStatementView::SchnorrBn254Pop(v) => {
            v.recipient_principal = recipient;
            v.suite_id.clone()
        }
        PopStatementView::AlternativeDDualPop(v) => {
            v.recipient_principal = recipient;
            v.suite_id.clone()
        }
        PopStatementView::MlKem1024PairwiseDeviceBinding(_)
        | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
            return Err("unexpected pairwise PoP form in aligned helper".into());
        }
    };
    let pop_statement = PopStatementProduct::try_new(PopStatementProductConstructorParams {
        form_descriptor: pop_form,
        view,
    })?;
    let (cred, verifier) = match pop_form {
        PopStatementFormDescriptor::SchnorrBls12_381Pop => (
            CredentialForm::BonehBoyenBls12_381Asset,
            VerifierForm::SchnorrG2Direct,
        ),
        PopStatementFormDescriptor::SchnorrBn254Pop => (
            CredentialForm::BonehBoyenBn254Asset,
            VerifierForm::SchnorrBn254G2FirstMessage,
        ),
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop => (
            CredentialForm::C12MpCat5Asset,
            VerifierForm::Lnp22VeCat5RegimeB,
        ),
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => (
            CredentialForm::C12MpCat3Asset,
            VerifierForm::Lnp22VeCat3RegimeB,
        ),
        PopStatementFormDescriptor::AlternativeDDualPop => (
            CredentialForm::AlternativeDDualEntitlement,
            VerifierForm::AlternativeDConjunctiveRegimeB,
        ),
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
            return Err("unexpected pairwise PoP form".into());
        }
    };
    let compatibility_statement = build_aligned_compat(
        suite_id,
        cred,
        pop_form.envelope_algebra(),
        verifier,
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;
    let expected_transcript_form = ChainStatementTranscriptFormDescriptor::RecipientPop(
        ChainPopTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Evm, pop_form)?,
    );
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        release_compatibility_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let compat_form = compatibility_statement.form_descriptor();
    let params = EncodeStatementTranscriptParams {
        plan_params,
        input_forms: ChainStatementInputForms::RecipientPopRegistration(RecipientPopInputForms {
            pop_form,
            compatibility_statement_form: compat_form,
            word_layout: ChainWordLayout::EvmWords256,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        expected_compatibility_form: compat_form,
        expected_transcript_form,
    };
    let input = RecipientPopTranscriptInput {
        caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: Caip2ChainNamespace::Eip155,
            chain_id: 8_453,
        })?,
        compatibility_statement,
        registry_contract: evm_principal(0x72)?,
        registrant_pq_key_commitment: build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            },
        ),
        pop_statement,
    };
    Ok((params, input))
}

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-ENCODE-STATEMENT-RESUME-BY-KEY-REFUSED@v2
/// Contract: IChainFormsPort::encode_statement_transcript refuses ResumeByKey fail-closed with PreEffectFailure, Selected(Evm), Bound(stage_key), and KeyPayloadMismatch.
/// Arrange: EvmChainFormsConcrete, default EncodeStatementTranscriptParams, and a ResumeByKey payload.
/// Act: invoke encode_statement_transcript.
/// Assert: returns Err(ChainFormsError) with PreEffectFailure, Selected(Evm), EncodeStatementTranscript operation, Bound(stage_key), and KeyPayloadMismatch.
#[test]
fn encode_statement_refuses_resume_by_key_fail_closed() {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_encode_statement_transcript_params(
        EncodeStatementTranscriptParamsOverrides::default(),
    );

    // Act
    let outcome = concrete.encode_statement_transcript(
        params,
        EncodeStatementTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeStatementTranscriptInvocationEnvelope::ResumeByKey,
        },
    );

    // Assert
    let expected_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    });
    assert_eq!(outcome, Err(expected_err));
} // encode_statement_refuses_resume_by_key_fail_closed

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-ENCODE-STATEMENT-DELIVERY-CHAINED-SCHNORR-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-DELIVERY-UNCHAINED-LNP22-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-DELIVERY-ALTERNATIVE-D-CONJUNCTIVE-SUCCESS@v2
/// Contract: IChainFormsPort::encode_statement_transcript encodes 32-byte-word-aligned EVM ABI transcripts across ChainedSchnorr (including PlaintextPublic decoupling over Blake3Bao1k compat suites), UnchainedLnp22 (Cat5 and Cat3), and AlternativeDConjunctive (preserving shared_t3_context_digest per S32) with verified decode_receipt round-trips.
/// Arrange: aligned delivery cases for ChainedSchnorrBls12_381AssetTransfer, UnchainedLnp22Cat5RegimeBAsset, UnchainedLnp22Cat3RegimeAAsset, and AlternativeDConjunctiveRegimeBTransfer.
/// Act: invoke encode_statement_transcript and decode_receipt on each emitted ChainStatementTranscriptProduct.
/// Assert: each output emits the exact expected EVM delivery transcript form, EvmWords256 32-byte-aligned wire bytes, matching DeliverySettlement summary, and intact shared_t3_context_digest on AlternativeDConjunctive.
#[test]
fn encode_statement_delivery_families_succeed_with_word_aligned_receipts()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let cases = [
        (
            "chained_schnorr_transfer_public_decoupling",
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            CommitmentSchemeId::Blake3Bao1k,
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ),
        (
            "unchained_lnp22_cat5",
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            CommitmentSchemeId::CtMerkle512_4kV1,
            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ),
        (
            "unchained_lnp22_cat3",
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            CommitmentSchemeId::CtMerkle512_4kV1,
            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ),
        (
            "alternative_d_conjunctive_transfer",
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            CommitmentSchemeId::CtMerkle512_4kV1,
            ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
        ),
    ];

    // Act & Assert
    for (label, stmt_form, root_form, compat_scheme, expected_delivery_form) in cases {
        let (params, input) = build_aligned_delivery_case(stmt_form, root_form, compat_scheme)?;
        let out = concrete.encode_statement_transcript(
            params,
            EncodeStatementTranscriptPayload {
                idempotency_key: stage_key,
                envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(
                    EncodeStatementTranscriptInput::DeliverySettlement(input),
                ),
            },
        )?;
        let expected_form =
            ChainStatementTranscriptFormDescriptor::Delivery(expected_delivery_form);
        assert_eq!(out.transcript_form, expected_form, "case `{label}` form");
        assert_eq!(out.word_layout, ChainWordLayout::EvmWords256);
        let decoded = out
            .transcript
            .decode_receipt(ChainStatementTranscriptReceiptParams {
                accepted_form: expected_form,
            })?;
        let (actual_form, wire_len, digest, shared_t3) = match decoded {
            ChainStatementTranscriptView::EvmChainedSchnorr(v) => (
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                v.canonical_transcript_bytes.len(),
                v.transcript_digest,
                None,
            ),
            ChainStatementTranscriptView::EvmUnchainedLnp22(v) => (
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
                v.canonical_transcript_bytes.len(),
                v.transcript_digest,
                None,
            ),
            ChainStatementTranscriptView::EvmAlternativeDConjunctive(v) => (
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
                v.canonical_transcript_bytes.len(),
                v.transcript_digest,
                Some(v.shared_t3_context_digest),
            ),
            ChainStatementTranscriptView::PqUnchainedLnp22(_)
            | ChainStatementTranscriptView::PqAlternativeDConjunctive(_)
            | ChainStatementTranscriptView::EvmRecipientPop(_)
            | ChainStatementTranscriptView::PqRecipientPop(_) => {
                return Err(format!("case `{label}` decoded unexpected transcript view").into());
            }
        };
        assert_eq!(actual_form, expected_delivery_form);
        assert!(ChainWordLayout::EvmWords256.is_word_aligned(wire_len));
        assert_ne!(digest, [0_u8; 32]);
        if let Some(shared_t3_digest) = shared_t3 {
            assert_ne!(shared_t3_digest, [0_u8; BYTES64_IDENTIFIER_BYTES]);
        }
        assert!(matches!(
            out.summary,
            StatementTranscriptBindingSummary::DeliverySettlement(ref summary)
                if summary.capability_choice == stmt_form.capability_choice()
        ));
    }
    Ok(())
} // encode_statement_delivery_families_succeed_with_word_aligned_receipts
