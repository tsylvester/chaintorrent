//! Keyed plaintext (`PlaintextKeyed`) Merkle commitment, slice extraction, and slice verification
//! round-trip and refusal tests for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingByteInputRole, HashingInput, HashingOperationKind,
    HashingOutput, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleRootForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::error::Blake3BaoErrorKind;

use super::test::{
    assert_member_value_refusal, build_test_member, make_byte_input, make_verification_secret,
    test_idempotency_key,
};
use super::test_merkle_and_slices::{make_range, verified_bytes_slice};

/// Covers: CR-02@v2, BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS@v2, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-SUCCESS@v2, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-REFUSAL@v2, BRANCH-INVOKE-VERIFY-SLICE-PROOF-SUCCESS@v2, BRANCH-INVOKE-VERIFY-SLICE-PROOF-REFUSAL@v2
/// Contract: PlaintextKeyed Merkle commit, slice extract, and slice verify bind the 32-byte verification secret across all leaves/parents, and refusals classify OutboardLengthMismatch, SliceRangeOutOfBounds, VerifiedSliceRootMismatch, and VerifiedSliceLengthMismatch cleanly.
/// Arrange: 2_500-byte plaintext payload, two distinct 32-byte verification secrets, and corrupted slice/outboard/range variants.
/// Act: commit and round-trip with matching secret, then test OOB range, mismatched object length, wrong secret, tampered slice bytes, and over-limit slice length.
/// Assert: matching secret succeeds while each refusal downcasts to its exact Blake3BaoErrorKind.
#[test]
fn keyed_plaintext_merkle_roundtrip_and_slice_refusals() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let payload: Vec<u8> = (0..2_500)
        .map(|i| u8::try_from((i * 13 + 3) & 0xFF).expect("byte"))
        .collect();
    let obj = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        4_096,
        payload.clone(),
    );
    let wrong_len_obj = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        4_096,
        payload[..1_500].to_vec(),
    );
    let sec_a = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        vec![0x11_u8; VERIFICATION_SECRET_BYTE_LENGTH],
    );
    let sec_b = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        vec![0x22_u8; VERIFICATION_SECRET_BYTE_LENGTH],
    );
    let keyed_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    // Act: Commit + Extract + Verify with sec_a
    let HashingOutput::CommitMerkle {
        root: root_a,
        outboard: Some(outboard_a),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: keyed_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: obj.clone(),
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect("keyed commit succeeds")
    else {
        panic!("expected keyed CommitMerkle with outboard");
    };
    let HashingOutput::ExtractVerifiedSlice { verified_slice } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: obj.clone(),
                    outboard: outboard_a.clone(),
                    slice_range: make_range(2_048, 700, 1_100),
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect("keyed extract succeeds")
    else {
        panic!("expected ExtractVerifiedSlice");
    };
    let HashingOutput::VerifySliceProof { verified_bytes } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: root_a.clone(),
                    candidate_slice: verified_slice.clone(),
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect("keyed verify succeeds")
    else {
        panic!("expected VerifySliceProof");
    };
    let decoded_keyed_view = verified_bytes
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_bytes.form(),
        })
        .expect("decodes")
        .view;
    // Assert
    assert_eq!(
        verified_bytes_slice(&decoded_keyed_view),
        &payload[700..1_800]
    );

    // Refusal 1: OutboardLengthMismatch
    let len_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: wrong_len_obj,
                    outboard: outboard_a.clone(),
                    slice_range: make_range(2_048, 0, 100),
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect_err("mismatched object length must be refused");
    let expected_1500_ob = CommitmentSchemeId::Blake3Bao1k
        .expected_outboard_byte_length(1_500)
        .expect("1500-byte outboard len");
    let actual_2500_ob = CommitmentSchemeId::Blake3Bao1k
        .expected_outboard_byte_length(2_500)
        .expect("2500-byte outboard len");
    assert!(
        assert_member_value_refusal(
            len_err,
            HashingOperationKind::ExtractVerifiedSlice,
            Blake3BaoErrorKind::OutboardLengthMismatch {
                object_byte_length: 1_500,
                expected_outboard_bytes: expected_1500_ob,
                actual_outboard_bytes: actual_2500_ob,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // Refusal 2: SliceRangeOutOfBounds
    let oob_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: obj.clone(),
                    outboard: outboard_a.clone(),
                    slice_range: make_range(2_048, 2_400, 200),
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect_err("OOB slice range must be refused");
    assert!(
        assert_member_value_refusal(
            oob_err,
            HashingOperationKind::ExtractVerifiedSlice,
            Blake3BaoErrorKind::SliceRangeOutOfBounds {
                object_byte_length: 2_500,
                slice_start: 2_400,
                slice_byte_length: 200,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // Refusal 3: Extract with wrong verification secret -> VerifiedSliceRootMismatch
    let extract_wrong_sec = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: obj,
                    outboard: outboard_a,
                    slice_range: make_range(2_048, 0, 100),
                    verification_secret: Some(sec_b.clone()),
                }),
            },
        )
        .expect_err("wrong secret on extract must be refused");
    assert!(
        assert_member_value_refusal(
            extract_wrong_sec,
            HashingOperationKind::ExtractVerifiedSlice,
            Blake3BaoErrorKind::VerifiedSliceRootMismatch,
            Vec::new(),
        )
        .is_empty()
    );

    // Refusal 4: Verify with wrong secret -> VerifiedSliceRootMismatch
    let verify_wrong_sec = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: root_a.clone(),
                    candidate_slice: verified_slice.clone(),
                    verification_secret: Some(sec_b),
                }),
            },
        )
        .expect_err("wrong secret on verify must be refused");
    assert!(
        assert_member_value_refusal(
            verify_wrong_sec,
            HashingOperationKind::VerifySliceProof,
            Blake3BaoErrorKind::VerifiedSliceRootMismatch,
            Vec::new(),
        )
        .is_empty()
    );

    // Refusal 5: Verify with tampered slice byte -> VerifiedSliceRootMismatch
    let mut tampered_view = verified_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: verified_slice.form(),
        })
        .expect("decodes")
        .view;
    tampered_view.slice_bytes[0] ^= 0xFF;
    let tampered_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: verified_slice.form(),
            view: tampered_view,
        })
        .expect("re-encodes");
    let verify_tampered = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 2_048,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: root_a.clone(),
                    candidate_slice: tampered_slice,
                    verification_secret: Some(sec_a.clone()),
                }),
            },
        )
        .expect_err("tampered slice must be refused");
    assert!(
        assert_member_value_refusal(
            verify_tampered,
            HashingOperationKind::VerifySliceProof,
            Blake3BaoErrorKind::VerifiedSliceRootMismatch,
            Vec::new(),
        )
        .is_empty()
    );

    // Refusal 6: Verify with candidate_slice exceeding max_slice_bytes -> VerifiedSliceLengthMismatch
    let slice_too_long = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 512,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: root_a,
                    candidate_slice: verified_slice,
                    verification_secret: Some(sec_a),
                }),
            },
        )
        .expect_err("slice exceeding stage max_slice_bytes must be refused");
    assert!(
        assert_member_value_refusal(
            slice_too_long,
            HashingOperationKind::VerifySliceProof,
            Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
                expected_bytes: 512,
                actual_bytes: 1_100,
            },
            Vec::new(),
        )
        .is_empty()
    );
} // keyed_plaintext_merkle_roundtrip_and_slice_refusals
