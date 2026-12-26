//! Tests for pre-decode acceptance member-originated refusals, pre-decode acceptance structural
//! form refusals, and pre-effect move recovery of unconsumed `SingleUseWrapper` inputs.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputRole, HashingCustomizationMode, HashingDigestSourceInput,
    HashingDomainTag, HashingDomainTagConstructorParams, HashingInput, HashingInputSlot,
    HashingOperationKind, HashingSecurityTier, HashingStagePlanParams, HashingXofOutputTarget,
    MAX_HASHING_XOF_OUTPUT_BYTES,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::error::{Blake3BaoErrorKind, Blake3BaoExclusionReason};

use super::test::{
    assert_member_value_refusal, build_test_member, make_byte_input, make_secret_single_use_input,
    make_secret_single_use_wrapper, make_verification_secret, test_idempotency_key,
};

fn uncustomized_tag() -> HashingDomainTag {
    HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid uncustomized tag")
}

/// Covers: CR-02@v2, CR-11, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL@v2
/// Contract: pre-decode acceptance refusals in the member-originated subset lift into Blake3BaoError (UnsupportedSecurityTier, OptionC1Exclusion, ConfidentialSourcePublicOutput, VerificationSecretPresenceMismatch, OutputByteLengthOutOfRange) and preserve unconsumed SingleUseWrapper custody by move.
/// Arrange: Blake3Bao HashingCallMember and Fresh inputs triggering each member-originated acceptance refusal, including single-use inputs.
/// Act: invoke member.port.invoke on each refused input, downcast &Blake3BaoError, and recover single-use wrappers.
/// Assert: every call returns ValueRefusal, downcasts to the exact expected Blake3BaoErrorKind, and recovers unconsumed SingleUseWrapper inputs intact.
#[test]
fn pre_decode_member_refusals_classify_option_c1_tier_confidentiality_secret_and_bounds() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let tag = uncustomized_tag();
    let sample_bytes = make_byte_input(HashingByteInputRole::AsServedPlaintext, 64, b"hi".to_vec());
    let claim_bytes = make_byte_input(HashingByteInputRole::ClaimSetTranscript, 64, b"c".to_vec());
    let domain_bytes = make_byte_input(HashingByteInputRole::DomainMessage, 64, b"msg".to_vec());
    let secret_32 = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        vec![0x42_u8; VERIFICATION_SECRET_BYTE_LENGTH],
    );

    // Act & Assert — 1. PostQuantumCategory5 -> UnsupportedSecurityTier + single-use recovery
    let su_for_tier = make_secret_single_use_input(vec![0xAA_u8; 16]);
    let expected_su_form = su_for_tier.form().single_use_form;
    let tier_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_for_tier),
                }),
            },
        )
        .expect_err("PQ tier must be refused");
    let recovered_tier = assert_member_value_refusal(
        tier_err,
        HashingOperationKind::DigestBytes64,
        Blake3BaoErrorKind::UnsupportedSecurityTier {
            requested_tier: HashingSecurityTier::PostQuantumCategory5,
        },
        vec![make_secret_single_use_wrapper(vec![0xAA_u8; 16])],
    );
    assert_eq!(recovered_tier.len(), 1);
    assert_eq!(recovered_tier[0].form_descriptor(), expected_su_form);
    assert_eq!(
        recovered_tier[0],
        make_secret_single_use_wrapper(vec![0xAA_u8; 16])
    );

    // 2. Option C1 exclusions: PlaintextPublic, ClaimSet, ClaimSetTranscript
    let public_pt_err = member
        .port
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
                    payload_bytes: sample_bytes.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect_err("PlaintextPublic must be refused");
    assert!(
        assert_member_value_refusal(
            public_pt_err,
            HashingOperationKind::CommitMerkle,
            Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::PublicPlaintextRoot,
            },
            Vec::new(),
        )
        .is_empty()
    );

    let claim_set_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: claim_bytes.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect_err("ClaimSet must be refused");
    assert!(
        assert_member_value_refusal(
            claim_set_err,
            HashingOperationKind::CommitMerkle,
            Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::ClaimSetObjectRole,
            },
            Vec::new(),
        )
        .is_empty()
    );

    let transcript_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: tag.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(claim_bytes),
                }),
            },
        )
        .expect_err("ClaimSetTranscript must be refused");
    assert!(
        assert_member_value_refusal(
            transcript_err,
            HashingOperationKind::DigestBytes64,
            Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::ClaimSetTranscriptInput,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // 3. Confidential source with public output -> ConfidentialSourcePublicOutput + recovery
    let su_conf = make_secret_single_use_input(vec![0xBB_u8; 16]);
    let conf_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: tag.clone(),
                    secret_output_form: None,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_conf),
                }),
            },
        )
        .expect_err("confidential source with public output must be refused");
    let recovered_conf = assert_member_value_refusal(
        conf_err,
        HashingOperationKind::DigestBytes64,
        Blake3BaoErrorKind::ConfidentialSourcePublicOutput,
        vec![make_secret_single_use_wrapper(vec![0xBB_u8; 16])],
    );
    assert_eq!(
        recovered_conf,
        vec![make_secret_single_use_wrapper(vec![0xBB_u8; 16])]
    );

    // 4. Verification secret presence mismatch (missing on Keyed, unexpected on Ciphertext)
    let missing_sec_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: sample_bytes,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("missing verification secret must be refused");
    assert!(
        assert_member_value_refusal(
            missing_sec_err,
            HashingOperationKind::CommitMerkle,
            Blake3BaoErrorKind::VerificationSecretPresenceMismatch {
                expected_present: true,
                actual_present: false,
            },
            Vec::new(),
        )
        .is_empty()
    );

    let cipher_bytes = make_byte_input(HashingByteInputRole::EncryptedPayload, 64, b"ct".to_vec());
    let unexpected_sec_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: cipher_bytes,
                    verification_secret: Some(secret_32),
                }),
            },
        )
        .expect_err("unexpected verification secret must be refused");
    assert!(
        assert_member_value_refusal(
            unexpected_sec_err,
            HashingOperationKind::CommitMerkle,
            Blake3BaoErrorKind::VerificationSecretPresenceMismatch {
                expected_present: false,
                actual_present: true,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // 5. Out-of-range XOF output length and wrong SecretDigestWidthMismatch
    let xof_zero_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: tag.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 0,
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(domain_bytes),
                }),
            },
        )
        .expect_err("zero XOF output must be refused");
    assert!(
        assert_member_value_refusal(
            xof_zero_err,
            HashingOperationKind::ExpandXof,
            Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                min_bytes: 1,
                max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                actual_bytes: 0,
            },
            Vec::new(),
        )
        .is_empty()
    );

    let su_width = make_secret_single_use_input(vec![0xCC_u8; 16]);
    let digest_width_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: tag,
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 32,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_width),
                }),
            },
        )
        .expect_err("non-64 secret digest width must be refused");
    // Assert
    let recovered_width = assert_member_value_refusal(
        digest_width_err,
        HashingOperationKind::DigestBytes64,
        Blake3BaoErrorKind::OutputByteLengthOutOfRange {
            min_bytes: 64,
            max_bytes: 64,
            actual_bytes: 32,
        },
        vec![make_secret_single_use_wrapper(vec![0xCC_u8; 16])],
    );
    assert_eq!(
        recovered_width,
        vec![make_secret_single_use_wrapper(vec![0xCC_u8; 16])]
    );
} // pre_decode_member_refusals_classify_option_c1_tier_confidentiality_secret_and_bounds

/// Covers: CR-02@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-FORM-REFUSAL@v2
/// Contract: structural HashingCompositionRefusal variants outside the member-originated subset project onto HashingErrorOrigin::PreEffectRefusal (ReceiptFormRefusal) on InputSlot or StageInputEnvelope and recover unconsumed SingleUseWrapper inputs by move.
/// Arrange: Blake3Bao HashingCallMember, a ByteInputRoleMismatch CommitMerkle input, and an OperationKindMismatch single-use input.
/// Act: invoke member.port.invoke on both structurally invalid inputs.
/// Assert: exact whole HashingError equality against PreEffectRefusal ReceiptForm on InputSlot(PayloadBytes) and StageInputEnvelope(CommitMerkle), with single-use wrapper recovered by move.
#[test]
fn pre_decode_structural_refusals_project_to_receipt_form_and_recover_single_use() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let wrong_role_form = HashingByteInputForm {
        input_role: HashingByteInputRole::DomainMessage,
        max_payload_bytes: 64,
    };
    let wrong_role_bytes =
        make_byte_input(HashingByteInputRole::DomainMessage, 64, b"wrong".to_vec());
    let expected_slot_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
                expected_form: None,
                received_form: HashingSlotForm::ByteInput(wrong_role_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });

    // Act 1: InputSlot projection (ByteInputRoleMismatch)
    let slot_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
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
        .expect_err("ByteInputRoleMismatch must be refused");

    // Act 2: StageInputEnvelope projection (OperationKindMismatch) with SingleUseWrapper recovery
    let su = make_secret_single_use_input(vec![0xDD_u8; 16]);
    let su_input = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(su),
    };
    let su_input_form = su_input.form();
    let op_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(su_input),
            },
        )
        .expect_err("OperationKindMismatch must be refused");

    // Assert
    assert_eq!(slot_err, expected_slot_err);
    assert!(slot_err.member_identifier().is_none());
    assert!(slot_err.into_unconsumed_single_use_inputs().is_empty());

    let expected_op_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::CommitMerkle),
                expected_form: None,
                received_form: HashingSlotForm::StageInput(su_input_form),
            },
            unconsumed_single_use_inputs: vec![make_secret_single_use_wrapper(vec![0xDD_u8; 16])],
        },
    });
    assert_eq!(op_err, expected_op_err);
    assert!(op_err.member_identifier().is_none());
    assert_eq!(
        op_err.into_unconsumed_single_use_inputs(),
        vec![make_secret_single_use_wrapper(vec![0xDD_u8; 16])]
    );
} // pre_decode_structural_refusals_project_to_receipt_form_and_recover_single_use
