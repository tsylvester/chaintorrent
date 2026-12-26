//! Unit tests for `IChainFormsPort::assemble_signed_intent`, `IChainFormsPort::extract_signed_intent_transcript`, and end-to-end `X33` re-signing invariance (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainFormsPlanParamsOverrides, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptReceiptParams,
    ChainIntentTranscriptView, ChainUnsignedIntentInputFormsOverrides, ChainWordLayout,
    DeploymentAllocationSlotExpectation, build_chain_assemble_intent_input_forms,
    build_chain_forms_plan_params, build_chain_unsigned_intent_input_forms,
};
use chain_forms_port::error::{ChainFormsInputSlot, ChainFormsSingleUseInput};
use chain_forms_port::port::{
    AssembleSignedIntentInput, AssembleSignedIntentInputOverrides,
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentParamsOverrides,
    AssembleSignedIntentPayload, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptInvocationEnvelope,
    ExtractSignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptPayload,
    IChainFormsPort, IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachmentsOverrides,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_input, build_assemble_signed_intent_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_extract_signed_intent_transcript_params, build_intent_protocol_attachments,
    build_intent_single_use_attachments,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EvmSignedIntentViewOverrides,
    IntentActionKind, IntentNonce, IntentNonceConstructorParams,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentReceiptParams,
    SignedIntentView, build_evm_signed_intent_view, build_signed_intent_product,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentView, HandshakeKeyCommitmentViewOverrides, ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    ReplayKeyingModeIdentifier, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
    build_handshake_key_commitment, build_handshake_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::EvmChainFormsDeclarationError;
use crate::error::{EvmChainFormsErrorDetail, EvmIntentFieldDefect};

use super::test_intents::{assert_evm_value_refusal, evm_principal, valid_allocation_wrapper};
use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ENCODE-UNSIGNED-INTENT-EIP712-SUCCESS@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-EVM-EIP712-SUCCESS@v2, BRANCH-EXTRACT-SIGNED-INTENT-EVM-EIP712-SUCCESS@v2
/// Contract: encode_unsigned_intent_transcript, assemble_signed_intent, and extract_signed_intent_transcript round-trip bit-for-bit identical ChainIntentTranscriptProduct, canonical_unsigned_transcript_bytes (480..=1_573_312 B, 32-byte aligned), and signature-byte-independent unsigned_txid across re-signing with distinct signature bytes and return all single-use inputs unconsumed.
/// Arrange: valid RegisterDeployment unsigned intent with a 65-byte single-use allocation wrapper, two distinct Secp256k1 signatures, and a RotatePqKeyCommitment intent signed by a RotationGuardedMlDsa87 anchor.
/// Act: encode unsigned intent, assemble two signed intents with distinct signatures, extract unsigned transcripts from both signed intents, and assemble a RotationGuardedMlDsa87 rotation intent.
/// Assert: returned single-use allocation equals the input wrapper, both extracted transcripts equal the original unsigned transcript bit-for-bit (proving X33 signature-byte-independent unsigned_txid), returned SignedIntentProducts stay intact, and RotationGuardedMlDsa87 extracts previous_commitment as the authorizing key.
#[test]
fn intent_lifecycle_roundtrips_with_x33_txid_invariance_and_rotation_authority()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let reg_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RegisterDeployment),
                    allocation_slot: Some(
                        DeploymentAllocationSlotExpectation::SingleUseAllocation(
                            DeploymentIdFormDescriptor::CanonicalBytes64,
                        ),
                    ),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let expected_alloc = valid_allocation_wrapper(0xA5)?;
    let input_alloc = valid_allocation_wrapper(0xA5)?;
    let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453,
    })?;
    let unsigned_input = build_encode_unsigned_intent_transcript_input(
        EncodeUnsignedIntentTranscriptInputOverrides {
            caip2_chain_id: Some(caip2.clone()),
            target_contract: Some(evm_principal(0x11)?),
            acting_identity: Some(evm_principal(0x22)?),
            action_kind: Some(IntentActionKind::RegisterDeployment),
            intent_nonce: Some(IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: 42,
            })?),
            expires_at_unix_seconds: Some(1_900_000_999),
            call_payload: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            single_use_attachments: Some(build_intent_single_use_attachments(
                IntentSingleUseAttachmentsOverrides {
                    deployment_allocation: Some(
                        IntentDeploymentAllocationAttachment::SingleUseAllocation(input_alloc),
                    ),
                    claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                },
            )),
            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
        },
    );

    // Act: 1. encode unsigned intent
    let unsigned_out = concrete.encode_unsigned_intent_transcript(
        reg_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                unsigned_input,
            )),
        },
    )?;

    // Act: 2. assemble with two distinct Secp256k1 signatures
    let hk_commit = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        view: HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::Secp256k1,
            commitment: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })?;
    let assemble_params =
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_assemble_intent_input_forms(
                ChainAssembleIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RegisterDeployment),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::Handshake(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                },
            )),
            expected_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        });
    let sig_bounds = signature_byte_bounds_for_scheme(SignatureSchemeId::Secp256k1);
    let assembled_a = concrete.assemble_signed_intent(
        assemble_params,
        AssembleSignedIntentPayload {
            idempotency_key: stage_key,
            envelope: AssembleSignedIntentInvocationEnvelope::Fresh(AssembleSignedIntentInput {
                intent_transcript: unsigned_out.intent_transcript.clone(),
                signer_key_commitment: IntentSignerKeyCommitmentInput::Handshake(hk_commit.clone()),
                signer_scheme: SignatureSchemeId::Secp256k1,
                signature_bytes: vec![0x33_u8; sig_bounds.min_bytes],
            }),
        },
    )?;
    let assembled_b = concrete.assemble_signed_intent(
        assemble_params,
        AssembleSignedIntentPayload {
            idempotency_key: stage_key,
            envelope: AssembleSignedIntentInvocationEnvelope::Fresh(AssembleSignedIntentInput {
                intent_transcript: unsigned_out.intent_transcript.clone(),
                signer_key_commitment: IntentSignerKeyCommitmentInput::Handshake(hk_commit),
                signer_scheme: SignatureSchemeId::Secp256k1,
                signature_bytes: vec![0x99_u8; sig_bounds.max_bytes],
            }),
        },
    )?;

    // Act: 3. extract unsigned transcripts from both re-signed intents
    let extract_params = build_extract_signed_intent_transcript_params(
        ExtractSignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            accepted_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let extracted_a = concrete.extract_signed_intent_transcript(
        extract_params,
        ExtractSignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                ExtractSignedIntentTranscriptInput {
                    signed_intent: assembled_a.signed_intent,
                },
            ),
        },
    )?;
    let extracted_b = concrete.extract_signed_intent_transcript(
        extract_params,
        ExtractSignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                ExtractSignedIntentTranscriptInput {
                    signed_intent: assembled_b.signed_intent,
                },
            ),
        },
    )?;

    // Act: 4. RotationGuardedMlDsa87 uses previous_commitment as authorizing signer key
    let prev_commit = [0x41_u8; BYTES64_IDENTIFIER_BYTES];
    let new_commit = [0x82_u8; BYTES64_IDENTIFIER_BYTES];
    let rot_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: prev_commit,
            new_commitment: new_commit,
            explicit_rotation_nonce: 1,
            authorizing_mldsa87_public_key: vec![0x51_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
            mldsa87_self_signature: vec![0x52_u8; ML_DSA_87_SIGNATURE_BYTES],
        }),
    })?;
    let rot_unsigned_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let rot_unsigned = concrete.encode_unsigned_intent_transcript(
        rot_unsigned_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        protocol_attachments: Some(build_intent_protocol_attachments(
                            IntentProtocolAttachmentsOverrides {
                                pq_key_commitment: Some(
                                    IntentPqCommitmentAttachment::PqCommitment(rot_pq.clone()),
                                ),
                                ..IntentProtocolAttachmentsOverrides::default()
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    )?;
    let rot_assemble_params =
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_assemble_intent_input_forms(
                ChainAssembleIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    signer_scheme: Some(SignatureSchemeId::MlDsa87),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::PqAnchor(
                        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                },
            )),
            expected_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        });
    let rot_assembled = concrete.assemble_signed_intent(
        rot_assemble_params,
        AssembleSignedIntentPayload {
            idempotency_key: stage_key,
            envelope: AssembleSignedIntentInvocationEnvelope::Fresh(AssembleSignedIntentInput {
                intent_transcript: rot_unsigned.intent_transcript,
                signer_key_commitment: IntentSignerKeyCommitmentInput::PqAnchor(rot_pq),
                signer_scheme: SignatureSchemeId::MlDsa87,
                signature_bytes: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
            }),
        },
    )?;
    let rot_decoded = rot_assembled
        .signed_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::EvmEip712,
        })?;

    // Assert
    assert_eq!(
        unsigned_out
            .returned_single_use_attachments
            .deployment_allocation,
        IntentDeploymentAllocationAttachment::SingleUseAllocation(expected_alloc),
    );
    assert_eq!(
        unsigned_out.intent_transcript,
        extracted_a.intent_transcript
    );
    assert_eq!(
        unsigned_out.intent_transcript,
        extracted_b.intent_transcript
    );
    assert_eq!(extracted_a.signer_summary, extracted_b.signer_summary);
    assert_eq!(extracted_a.signer_summary.caip2_chain_id, caip2);
    assert_eq!(
        extracted_a.signer_summary.signer_key_commitment_bytes,
        [0x61_u8; BYTES64_IDENTIFIER_BYTES],
    );
    let decoded_unsigned =
        unsigned_out
            .intent_transcript
            .decode_receipt(ChainIntentTranscriptReceiptParams {
                accepted_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
            })?;
    match decoded_unsigned {
        ChainIntentTranscriptView::EvmEip712(v) => {
            assert!((480..=1_573_312).contains(&v.canonical_unsigned_transcript_bytes.len()));
            assert!(
                ChainWordLayout::EvmWords256
                    .is_word_aligned(v.canonical_unsigned_transcript_bytes.len()),
            );
            assert_ne!(v.unsigned_txid, v.eip712_signing_digest);
        }
        ChainIntentTranscriptView::PqMlDsa87(_) => {
            return Err("expected EvmEip712 intent transcript view".into());
        }
    }
    for (returned_signed, expected_sig) in [
        (
            &extracted_a.signed_intent,
            vec![0x33_u8; sig_bounds.min_bytes],
        ),
        (
            &extracted_b.signed_intent,
            vec![0x99_u8; sig_bounds.max_bytes],
        ),
    ] {
        let decoded = returned_signed.decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::EvmEip712,
        })?;
        assert!(matches!(
            decoded,
            SignedIntentView::EvmEip712(ref v) if v.signature_bytes == expected_sig
        ));
    }
    assert!(matches!(
        rot_decoded,
        SignedIntentView::EvmEip712(ref v) if v.signer_key_commitment == prev_commit
    ));
    Ok(())
} // intent_lifecycle_roundtrips_with_x33_txid_invariance_and_rotation_authority

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ASSEMBLE-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-DECODE-OR-AUTHORITY-REFUSED@v2
/// Contract: assemble_signed_intent refuses non-MlDsa87 RotatePqKeyCommitment, all-zero signatures, and out-of-bounds signature lengths; extract_signed_intent_transcript refuses wrong descriptors and unauthorized Secp256k1 RotatePqKeyCommitment while recovering SignedIntentProduct intact by move.
/// Arrange: refusal fixtures for assemble_signed_intent (Secp256k1 rotation, all-zero signature, out-of-bounds signature length) and extract_signed_intent_transcript (PqNativeMlDsa87 descriptor mismatch, Secp256k1-signed RotatePqKeyCommitment EvmEip712 intent).
/// Act: invoke assemble_signed_intent and extract_signed_intent_transcript across every refusal case.
/// Assert: every call equals its whole expected ChainFormsError, downcasts to its whole expected EvmChainFormsError, and every extract_signed_intent_transcript refusal recovers the move-only SignedIntentProduct value-equal by move.
#[test]
fn assemble_and_extract_signed_intent_refuse_invalid_authority_and_recover_custody() {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let rot_secp_params =
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_assemble_intent_input_forms(
                ChainAssembleIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    signer_scheme: Some(SignatureSchemeId::Secp256k1),
                    signer_commitment_form: Some(ChainIntentSignerCommitmentForm::Handshake(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    )),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                },
            )),
            expected_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        });
    let rot_secp_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    ..HandshakeKeyCommitmentViewOverrides::default()
                },
            )),
        });
    let lock_params = build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
        plan_params: Some(plan_params),
        input_forms: Some(build_chain_assemble_intent_input_forms(
            ChainAssembleIntentInputFormsOverrides {
                action_kind: Some(IntentActionKind::Lock),
                signer_scheme: Some(SignatureSchemeId::MlDsa87),
                signer_commitment_form: Some(ChainIntentSignerCommitmentForm::PqAnchor(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                )),
                ..ChainAssembleIntentInputFormsOverrides::default()
            },
        )),
        expected_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
    });
    let pq_init = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        ..PqKeyCommitmentConstructorParamsOverrides::default()
    });
    let extract_params = build_extract_signed_intent_transcript_params(
        ExtractSignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            accepted_signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let assemble_cases = [
        (
            "assemble_rot_secp",
            "BRANCH-ASSEMBLE-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED",
            rot_secp_params,
            build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                signer_scheme: Some(SignatureSchemeId::Secp256k1),
                signer_key_commitment: Some(IntentSignerKeyCommitmentInput::Handshake(
                    rot_secp_commitment,
                )),
                signature_bytes: Some(vec![0x55_u8; 64]),
                ..AssembleSignedIntentInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::SignerScheme,
                source: ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme {
                    chain_forms: ChainFormsIdentifier::Evm,
                    action_kind: IntentActionKind::RotatePqKeyCommitment,
                    signer_scheme: SignatureSchemeId::Secp256k1,
                },
            },
        ),
        (
            "assemble_zero_sig",
            "BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED",
            lock_params,
            build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                signer_scheme: Some(SignatureSchemeId::MlDsa87),
                signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(
                    pq_init.clone(),
                )),
                signature_bytes: Some(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                ..AssembleSignedIntentInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::IntentSignature,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            },
        ),
        (
            "assemble_short_sig",
            "BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED",
            lock_params,
            build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                signer_scheme: Some(SignatureSchemeId::MlDsa87),
                signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(pq_init)),
                signature_bytes: Some(vec![0x77_u8; 10]),
                ..AssembleSignedIntentInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::WireLengthOutOfBounds {
                slot: ChainFormsInputSlot::IntentSignature,
                actual_byte_length: 10,
                min_byte_length: ML_DSA_87_SIGNATURE_BYTES,
                max_byte_length: ML_DSA_87_SIGNATURE_BYTES,
            },
        ),
    ];
    let extract_cases = [
        (
            "extract_slot_mismatch",
            "BRANCH-EXTRACT-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED",
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                ..SignedIntentConstructorParamsOverrides::default()
            }),
            EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            },
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                ..SignedIntentConstructorParamsOverrides::default()
            }),
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                ..SignedIntentConstructorParamsOverrides::default()
            }),
        ),
        (
            "extract_unauthorized_rot",
            "BRANCH-EXTRACT-SIGNED-INTENT-DECODE-OR-AUTHORITY-REFUSED",
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        signer_scheme: Some(SignatureSchemeId::Secp256k1),
                        ..EvmSignedIntentViewOverrides::default()
                    },
                ))),
            }),
            EvmChainFormsErrorDetail::Declaration(
                EvmChainFormsDeclarationError::IntentSignerSchemeRefused {
                    scheme_id: SignatureSchemeId::Secp256k1,
                    action_kind: IntentActionKind::RotatePqKeyCommitment,
                },
            ),
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        signer_scheme: Some(SignatureSchemeId::Secp256k1),
                        ..EvmSignedIntentViewOverrides::default()
                    },
                ))),
            }),
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        signer_scheme: Some(SignatureSchemeId::Secp256k1),
                        ..EvmSignedIntentViewOverrides::default()
                    },
                ))),
            }),
        ),
    ];

    // Act
    let assemble_results = assemble_cases.map(|(label, branch, params, input, expected)| {
        let outcome = concrete.assemble_signed_intent(
            params,
            AssembleSignedIntentPayload {
                idempotency_key: stage_key,
                envelope: AssembleSignedIntentInvocationEnvelope::Fresh(input),
            },
        );
        (label, branch, outcome, expected)
    });
    let extract_results = extract_cases.map(
        |(label, branch, signed_intent, expected, recovered, outer_recovered)| {
            let outcome = concrete.extract_signed_intent_transcript(
                extract_params,
                ExtractSignedIntentTranscriptPayload {
                    idempotency_key: stage_key,
                    envelope: ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                        ExtractSignedIntentTranscriptInput { signed_intent },
                    ),
                },
            );
            (label, branch, outcome, expected, recovered, outer_recovered)
        },
    );

    // Assert
    for (label, _branch, outcome, expected_detail) in assemble_results {
        assert_evm_value_refusal(
            label,
            ChainFormsOperationKind::AssembleSignedIntent,
            stage_key,
            outcome.err(),
            expected_detail,
            Vec::new(),
            Vec::new(),
        );
    }
    for (label, _branch, outcome, expected_detail, recovered, outer_recovered) in extract_results {
        assert_evm_value_refusal(
            label,
            ChainFormsOperationKind::ExtractSignedIntentTranscript,
            stage_key,
            outcome.err(),
            expected_detail,
            vec![ChainFormsSingleUseInput::SignedIntent(recovered)],
            vec![ChainFormsSingleUseInput::SignedIntent(outer_recovered)],
        );
    }
} // assemble_and_extract_signed_intent_refuse_invalid_authority_and_recover_custody
