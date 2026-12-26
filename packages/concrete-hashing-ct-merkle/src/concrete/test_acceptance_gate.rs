//! Unit tests proving on-receipt `accept_hashing_forms` refusal projection onto `InputSlot` and `StageInputEnvelope`
//! with intact `SingleUseWrapper` move recovery for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingInputForm, HashingInputSlot,
    HashingOperationKind, HashingSecurityTier, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleOutboardForm, MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_custody_challenge_product,
    build_merkle_outboard_product, build_merkle_root_product, build_merkle_verified_slice_product,
};

use super::build_ct_merkle_hashing_concrete;
use super::test::{
    make_byte_input, make_secret_single_use, make_single_use_product, make_verification_secret,
    test_key,
};

/// Covers: CR-02@v2, CR-11, EC-02, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED@v2
/// Contract: IHashingPort::invoke enforces accept_hashing_forms ahead of product receipt decoding, projecting slot-level refusals onto InputSlot and envelope/cross-slot refusals onto StageInputEnvelope while preserving unconsumed SingleUseWrapper custody by move.
/// Arrange: CtMerkleHashingConcrete and unaccepted invocations covering CommitmentSchemeMismatch (InputSlot), ByteInputRoleMismatch (InputSlot), SliceRangeExceedsStageLimit (InputSlot), UnsupportedRootFormForSliceVerification (InputSlot), UnexpectedVerificationSecret (InputSlot), ExpectedRootSliceMismatch (InputSlot), InvalidCustodyChallengeSlotPhase (InputSlot), and ConfidentialSourceRequiresSecretOutput (StageInputEnvelope with SingleUseWrapper).
/// Act: invoke each unaccepted request directly on CtMerkleHashingConcrete and commit the recovered SingleUseWrapper.
/// Assert: every invocation fails with whole-error equal PreEffectRefusal ReceiptFormRefusal carrying the exact expected HashingReceiptSlot and HashingSlotForm, and the recovered SingleUseWrapper commits cleanly once under OutputEmission.
#[test]
fn invoke_refuses_unaccepted_forms_with_slot_projection_and_single_use_recovery() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();

    // Act & Assert — 1. ByteInputRoleMismatch -> InputSlot(PayloadBytes)
    let wrong_role_bytes = make_byte_input(HashingByteInputRole::DomainMessage, 64, vec![1, 2, 3]);
    let wrong_role_form = wrong_role_bytes.form();
    let err_role = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: wrong_role_bytes,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("wrong byte role must fail acceptance");
    assert_eq!(
        err_role,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
                    expected_form: None,
                    received_form: HashingSlotForm::ByteInput(wrong_role_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 2. UnexpectedVerificationSecret -> InputSlot(VerificationSecret)
    let unexpected_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x33,
    );
    let unexpected_secret_form = unexpected_secret.form();
    let err_secret = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: make_byte_input(
                        HashingByteInputRole::AsServedPlaintext,
                        64,
                        vec![9],
                    ),
                    verification_secret: Some(unexpected_secret),
                }),
            },
        )
        .expect_err("unexpected verification secret must fail acceptance");
    assert_eq!(
        err_secret,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::VerificationSecret),
                    expected_form: None,
                    received_form: HashingSlotForm::VerificationSecret(unexpected_secret_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 3. SliceRangeExceedsStageLimit -> InputSlot(SliceRange)
    let oversized_range =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: 8_192,
            },
            view: HashingSliceRangeView {
                slice_start: 0,
                slice_byte_length: 4_096,
            },
        })
        .expect("valid range product");
    let oversized_range_form = oversized_range.form();
    let err_range = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: make_byte_input(
                        HashingByteInputRole::AsServedPlaintext,
                        8_192,
                        vec![0x11; 4_096],
                    ),
                    outboard: build_merkle_outboard_product(Default::default()),
                    slice_range: oversized_range,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("slice range exceeding stage limit must fail acceptance");
    assert_eq!(
        err_range,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::SliceRange),
                    expected_form: None,
                    received_form: HashingSlotForm::SliceRange(oversized_range_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 4. UnsupportedRootFormForSliceVerification -> InputSlot(ExpectedRoot)
    let absent_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextAbsent {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextAbsent),
    });
    let absent_root_form = absent_root.form();
    let err_absent = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: absent_root,
                    candidate_slice: build_merkle_verified_slice_product(Default::default()),
                    verification_secret: None,
                }),
            },
        )
        .expect_err("PlaintextAbsent root for slice verification must fail acceptance");
    assert_eq!(
        err_absent,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::ExpectedRoot),
                    expected_form: None,
                    received_form: HashingSlotForm::MerkleRoot(absent_root_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 5. ExpectedRootSliceMismatch -> InputSlot(CandidateSlice)
    let public_root = build_merkle_root_product(Default::default());
    let ciphertext_slice_form = MerkleVerifiedSliceForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let ciphertext_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(ciphertext_slice_form),
            view: None,
        });
    let err_root_slice = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: public_root,
                    candidate_slice: ciphertext_slice,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("root/slice mismatch must fail acceptance");
    assert_eq!(
        err_root_slice,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::CandidateSlice),
                    expected_form: None,
                    received_form: HashingSlotForm::MerkleVerifiedSlice(ciphertext_slice_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 6. CommitmentSchemeMismatch -> InputSlot(Outboard)
    let bao_outboard_form = MerkleOutboardForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(bao_outboard_form),
            view: None,
        });
    let err_scheme = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: make_byte_input(
                        HashingByteInputRole::EncryptedPayload,
                        8_192,
                        vec![0x22; 1_024],
                    ),
                    outboard: bao_outboard,
                    slice_range: HashingSliceRangeProduct::try_new(
                        HashingSliceRangeProductConstructorParams {
                            form: HashingSliceRangeForm {
                                max_slice_bytes: 4_096,
                            },
                            view: HashingSliceRangeView {
                                slice_start: 0,
                                slice_byte_length: 1_024,
                            },
                        },
                    )
                    .expect("valid range"),
                    verification_secret: None,
                }),
            },
        )
        .expect_err("Blake3Bao1k outboard on CtMerkle must fail acceptance");
    assert_eq!(
        err_scheme,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::Outboard),
                    expected_form: None,
                    received_form: HashingSlotForm::MerkleOutboard(bao_outboard_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 7. InvalidCustodyChallengeSlotPhase -> InputSlot(AuditPacket)
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let request_prod: MerkleCustodyChallengeProduct =
        build_merkle_custody_challenge_product(Default::default());
    let err_phase = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AuditCustodyResponse {
                    challenge_request: request_prod.clone(),
                    audit_packet: request_prod,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("Request in AuditPacket slot must fail acceptance");
    assert_eq!(
        err_phase,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::InputSlot(HashingInputSlot::AuditPacket),
                    expected_form: None,
                    received_form: HashingSlotForm::MerkleCustodyChallenge(req_form),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    );

    // 8. StageInputEnvelope refusal (ConfidentialSourceRequiresSecretOutput) preserving SingleUseWrapper by move
    let sent_su = make_secret_single_use(vec![0x7A; 16]);
    let expected_su = make_secret_single_use(vec![0x7A; 16]);
    let su_prod = make_single_use_product(sent_su);
    let su_input = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
    };
    let su_input_form: HashingInputForm = su_input.form();
    let err_confidential = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: HashingDomainTag::try_new(HashingDomainTagConstructorParams {
                        customization_mode: HashingCustomizationMode::Uncustomized,
                        tag_bytes: Vec::new(),
                    })
                    .expect("valid tag"),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(su_input),
            },
        )
        .expect_err("confidential single-use source targeting public digest must fail acceptance");
    assert_eq!(
        err_confidential,
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::StageInputEnvelope(
                        HashingOperationKind::DigestBytes64
                    ),
                    expected_form: None,
                    received_form: HashingSlotForm::StageInput(su_input_form),
                },
                unconsumed_single_use_inputs: vec![expected_su],
            },
        })
    );
    let mut recovered = err_confidential.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    let commit_receipt = recovered
        .pop()
        .expect("one recovered wrapper")
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered SingleUseWrapper must commit cleanly once");
    assert_eq!(
        commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // invoke_refuses_unaccepted_forms_with_slot_projection_and_single_use_recovery
