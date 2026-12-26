//! Unit tests for `IChainFormsPort::encode_statement_transcript` refusal branches and on-chain recipient PoP registration (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationError, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptReceiptParams,
    ChainStatementTranscriptView, ChainWordLayout, RecipientPopInputFormsOverrides,
    build_recipient_pop_input_forms,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptParamsOverrides, EncodeStatementTranscriptPayload, IChainFormsPort,
    StatementTranscriptBindingSummary, build_encode_statement_transcript_params,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementConstructorParams, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementView, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView, arb_malformed_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, build_pop_statement_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{EvmDeliveryTranscriptFamily, EvmPopTranscriptFamily};
use crate::error::{EvmCanonicalFramingDefect, EvmChainFormsErrorDetail, EvmIntentFieldDefect};

use super::test_intents::assert_evm_value_refusal;

use super::test_statement::{
    build_aligned_compat, build_aligned_delivery_case, build_aligned_pop_case,
};
use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-ENCODE-STATEMENT-SLOT-OR-ACCEPTANCE-REFUSED@v2
/// Contract: IChainFormsPort::encode_statement_transcript refuses cross-namespace ChainPq, mismatched input arms, non-EvmBytes20 registry_contract or non-InitialMlDsa87Anchor registrant_pq_key_commitment on RecipientPopRegistration, off-chain Q17g pairwise PoPs, Grant on Entitlement, and Pq transcript expectations before decoding.
/// Arrange: seven pre-decode refusal cases covering each declared refusal trigger.
/// Act: invoke encode_statement_transcript across all seven cases.
/// Assert: every case equals its whole expected ChainFormsError and downcasts to its whole expected EvmChainFormsError.
#[test]
fn encode_statement_refuses_slot_mismatches_and_acceptance_conflicts()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let (del_params, del_input) = build_aligned_delivery_case(
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;
    let (pop_params, pop_input) =
        build_aligned_pop_case(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop)?;

    let mut wrong_ns_del = del_input.clone();
    wrong_ns_del.caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: 8_453,
    })?;

    let mut pq_registry_pop = pop_input.clone();
    pq_registry_pop.registry_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })?;

    let mut rot_pq_pop = pop_input.clone();
    rot_pq_pop.registrant_pq_key_commitment =
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: None,
        });

    let pairwise_params =
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            input_forms: Some(ChainStatementInputForms::RecipientPopRegistration(
                build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
                    pop_form: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
                    ..RecipientPopInputFormsOverrides::default()
                }),
            )),
            expected_transcript_form: Some(ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
            )),
            ..EncodeStatementTranscriptParamsOverrides::default()
        });
    let mut pairwise_pop = pop_input.clone();
    pairwise_pop.pop_statement =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
            view: None,
        });

    let mut pq_expected_params = del_params;
    pq_expected_params.expected_transcript_form = ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
    );

    let (mut grant_entitlement_params, alt_d_del_input) = build_aligned_delivery_case(
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;
    if let ChainStatementInputForms::DeliveryStatement(ref mut forms) =
        grant_entitlement_params.input_forms
    {
        forms.purpose = DeliveryPurpose::Grant;
    }

    let cases = [
        (
            "wrong_caip2_namespace",
            del_params,
            EncodeStatementTranscriptInput::DeliverySettlement(wrong_ns_del),
            EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            },
        ),
        (
            "mismatched_arm",
            del_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(pop_input),
            EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "pop_pq_registry_contract",
            pop_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(pq_registry_pop),
            EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::TargetContract,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "pop_rotation_guarded_pq_anchor",
            pop_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(rot_pq_pop),
            EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::PqKeyCommitment,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "pairwise_q17g_pop",
            pairwise_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(pairwise_pop),
            EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::RecipientPop,
                source: ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
                    chain_forms: ChainFormsIdentifier::Evm,
                    pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                    source: ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
                        pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                    },
                },
            },
        ),
        (
            "pq_expected_transcript_form",
            pq_expected_params,
            EncodeStatementTranscriptInput::DeliverySettlement(del_input),
            EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::StatementTranscript,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "grant_on_entitlement_alt_d",
            grant_entitlement_params,
            EncodeStatementTranscriptInput::DeliverySettlement(alt_d_del_input),
            EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::DeliveryStatement,
                source: ChainFormsCompositionRefusal::DisallowedDeliveryPurpose {
                    statement_form:
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    identity_scope: IdentityScope::Entitlement,
                    purpose: DeliveryPurpose::Grant,
                },
            },
        ),
    ];

    // Act & Assert
    for (label, params, input, expected_detail) in cases {
        let outcome = concrete.encode_statement_transcript(
            params,
            EncodeStatementTranscriptPayload {
                idempotency_key: stage_key,
                envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(input),
            },
        );
        assert_evm_value_refusal(
            label,
            ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key,
            outcome.err(),
            expected_detail,
            Vec::new(),
            Vec::new(),
        );
    }
    Ok(())
} // encode_statement_refuses_slot_mismatches_and_acceptance_conflicts

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-ENCODE-STATEMENT-DECODE-OR-BINDING-REFUSED@v2
/// Contract: IChainFormsPort::encode_statement_transcript refuses chain_id disagreement, Option C1 PlaintextKeyed commitment-scheme mismatch, PoP suite_id disagreement, non-EvmBytes20 delivery principals, and malformed PoP registry_contract receipt with DeliveryTranscript or PopTranscript ValueRefusal and downcastable EvmChainFormsError.
/// Arrange: five post-acceptance decode/binding refusal cases covering mismatched CAIP-2 chain_id, PlaintextKeyed Blake3Bao1k vs compat CtMerkle512_4kV1, mismatched PoP compatibility suite_id, ProtocolBytes64 principals inside DeliveryStatement, and malformed EvmBytes20 registry_contract on RecipientPopRegistration.
/// Act: invoke encode_statement_transcript on each case.
/// Assert: every case equals its whole expected ChainFormsError and downcasts to its whole expected EvmChainFormsError carrying DeliveryTranscript or PopTranscript detail.
#[test]
fn encode_statement_refuses_cross_product_binding_conflicts()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let (del_params, mut wrong_chain_del) = build_aligned_delivery_case(
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;
    wrong_chain_del.caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: wrong_chain_del.caip2_chain_id.chain_id().saturating_add(7),
    })?;

    let (keyed_mismatch_params, keyed_mismatch_del) = build_aligned_delivery_case(
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;

    let (pop_params, mut wrong_suite_pop) =
        build_aligned_pop_case(PopStatementFormDescriptor::SchnorrBls12_381Pop)?;
    wrong_suite_pop.compatibility_statement = build_aligned_compat(
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })?,
        CredentialForm::BonehBoyenBls12_381Asset,
        EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        VerifierForm::SchnorrG2Direct,
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;

    let (pq_principals_params, mut pq_principals_del) = build_aligned_delivery_case(
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        CommitmentSchemeId::CtMerkle512_4kV1,
    )?;
    let mut pq_principals_view =
        pq_principals_del
            .delivery_statement
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
            })?;
    if let DeliveryStatementView::ChainedSchnorrBn254AssetMint(ref mut view) = pq_principals_view {
        let pq_principal = |fill: u8| -> Result<PrincipalId, Box<dyn std::error::Error>> {
            Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                }),
            })?)
        };
        let pq_entitlement = |fill: u8| -> Result<EntitlementId, Box<dyn std::error::Error>> {
            Ok(EntitlementId::try_new(EntitlementIdConstructorParams {
                form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
                view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                }),
            })?)
        };
        view.common.entitlement_contract = pq_principal(0x81)?;
        view.common.author_principal = pq_principal(0x82)?;
        view.common.recipient_principal = pq_principal(0x83)?;
        let pq_ent = pq_entitlement(0x84)?;
        view.common.source_entitlement = pq_ent.clone();
        view.common.target_entitlement = pq_ent;
    }
    pq_principals_del.delivery_statement =
        DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
            form_descriptor: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
            view: pq_principals_view,
        })?;

    let (bad_reg_pop_params, mut bad_reg_pop) =
        build_aligned_pop_case(PopStatementFormDescriptor::SchnorrBls12_381Pop)?;
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A; 32]),
    );
    bad_reg_pop.registry_contract =
        arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
            .new_tree(&mut runner)
            .map(|tree| tree.current())
            .map_err(|reason| format!("malformed principal strategy failed: {reason}"))?;

    let cases = [
        (
            "delivery_chain_id_mismatch",
            del_params,
            EncodeStatementTranscriptInput::DeliverySettlement(wrong_chain_del),
            EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "plaintext_keyed_scheme_mismatch",
            keyed_mismatch_params,
            EncodeStatementTranscriptInput::DeliverySettlement(keyed_mismatch_del),
            EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "pop_suite_id_mismatch",
            pop_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(wrong_suite_pop),
            EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "delivery_pq_principals",
            pq_principals_params,
            EncodeStatementTranscriptInput::DeliverySettlement(pq_principals_del),
            EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::TargetContract,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
        (
            "pop_malformed_registry_contract",
            bad_reg_pop_params,
            EncodeStatementTranscriptInput::RecipientPopRegistration(bad_reg_pop),
            EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::TargetContract,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            },
        ),
    ];

    // Act & Assert
    for (label, params, input, expected_detail) in cases {
        let outcome = concrete.encode_statement_transcript(
            params,
            EncodeStatementTranscriptPayload {
                idempotency_key: stage_key,
                envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(input),
            },
        );
        assert_evm_value_refusal(
            label,
            ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key,
            outcome.err(),
            expected_detail,
            Vec::new(),
            Vec::new(),
        );
    }
    Ok(())
} // encode_statement_refuses_cross_product_binding_conflicts

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-ENCODE-STATEMENT-RECIPIENT-POP-SUCCESS@v2
/// Contract: IChainFormsPort::encode_statement_transcript encodes 32-byte-word-aligned EVM ABI recipient PoP transcripts across ClassicalSchnorr, MlweT1ShortKey, and AlternativeDDual binding registry_contract and registrant_pq_key_commitment into EvmRecipientPopTranscriptView and RecipientPopTranscriptSummary.
/// Arrange: aligned RecipientPopRegistration inputs across SchnorrBls12_381Pop, MlweCat5T1ShortKeyPop, and AlternativeDDualPop.
/// Act: invoke encode_statement_transcript and decode_receipt on each emitted transcript.
/// Assert: each output matches its expected EVM PoP descriptor, binds input.registry_contract and input.registrant_pq_key_commitment, and produces 32-byte-aligned canonical bytes and a matching RecipientPopRegistration summary.
#[test]
fn encode_statement_recipient_pop_families_succeed_and_bind_registry_and_pq_anchor()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let cases = [
        (
            PopStatementFormDescriptor::SchnorrBls12_381Pop,
            ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
        ),
        (
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
        ),
        (
            PopStatementFormDescriptor::AlternativeDDualPop,
            ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
        ),
    ];

    // Act & Assert
    for (pop_form, expected_pop_tr) in cases {
        let (params, input) = build_aligned_pop_case(pop_form)?;
        let expected_registry = input.registry_contract.clone();
        let expected_pq = input.registrant_pq_key_commitment.clone();
        let out = concrete.encode_statement_transcript(
            params,
            EncodeStatementTranscriptPayload {
                idempotency_key: stage_key,
                envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(input),
                ),
            },
        )?;
        let expected_form = ChainStatementTranscriptFormDescriptor::RecipientPop(expected_pop_tr);
        assert_eq!(out.transcript_form, expected_form);
        assert_eq!(out.word_layout, ChainWordLayout::EvmWords256);
        let decoded = out
            .transcript
            .decode_receipt(ChainStatementTranscriptReceiptParams {
                accepted_form: expected_form,
            })?;
        match decoded {
            ChainStatementTranscriptView::EvmRecipientPop(v) => {
                assert_eq!(v.pop_form, expected_pop_tr);
                assert_eq!(v.source_pop_form, pop_form);
                assert_eq!(v.registry_contract, expected_registry);
                assert_eq!(v.recipient_pq_key_commitment, expected_pq);
                assert!(
                    ChainWordLayout::EvmWords256
                        .is_word_aligned(v.canonical_transcript_bytes.len()),
                );
                assert_ne!(v.transcript_digest, [0_u8; 32]);
            }
            ChainStatementTranscriptView::EvmChainedSchnorr(_)
            | ChainStatementTranscriptView::EvmUnchainedLnp22(_)
            | ChainStatementTranscriptView::EvmAlternativeDConjunctive(_)
            | ChainStatementTranscriptView::PqUnchainedLnp22(_)
            | ChainStatementTranscriptView::PqAlternativeDConjunctive(_)
            | ChainStatementTranscriptView::PqRecipientPop(_) => {
                return Err("expected EvmRecipientPop decoded view".into());
            }
        }
        assert!(matches!(
            out.summary,
            StatementTranscriptBindingSummary::RecipientPopRegistration(ref summary)
                if summary.pop_form == pop_form
                    && summary.public_key_form
                        == EnvelopePublicKeyFormDescriptor::from_algebra(pop_form.envelope_algebra())
                    && summary.registrant_pq_key_commitment == expected_pq
        ));
    }
    Ok(())
} // encode_statement_recipient_pop_families_succeed_and_bind_registry_and_pq_anchor
