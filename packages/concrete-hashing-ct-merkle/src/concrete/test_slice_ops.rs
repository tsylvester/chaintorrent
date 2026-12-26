//! Unit tests proving `ExtractVerifiedSlice` and `VerifySliceProof` across `0`-byte root leaves, `16 KiB` pieces
//! inside `4 MiB` objects (`1_416`-byte proof), non-leaf-aligned keyed boundary witnesses, max-slice bounds, and
//! malformed/tampered refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingByteInputRole, HashingDeclarationError, HashingInput,
    HashingOutput, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
    HashingVerifiedBytesView,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleOutboardForm,
    MerkleRootForm, MerkleRootProduct, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, arb_malformed_merkle_outboard_product,
    arb_malformed_merkle_root_product, arb_malformed_merkle_verified_slice_product,
};

use crate::error::CtMerkleError;

use super::build_ct_merkle_hashing_concrete;
use super::test::{
    assert_member_value_refusal, assert_member_value_refusal_with_recovery, deterministic_pattern,
    invoke_fresh, make_byte_input, make_verification_secret, test_key,
};

fn make_range(
    max_slice_bytes: u32,
    slice_start: u64,
    slice_byte_length: u32,
) -> HashingSliceRangeProduct {
    HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
        form: HashingSliceRangeForm { max_slice_bytes },
        view: HashingSliceRangeView {
            slice_start,
            slice_byte_length,
        },
    })
    .expect("valid slice range")
}

/// Covers: CR-02@v2, EC-02, E93, BRANCH-EXTRACT-SLICE-SUCCESS@v2, BRANCH-VERIFY-SLICE-SUCCESS@v2
/// Contract: ExtractVerifiedSlice and VerifySliceProof round-trip 0-byte root leaves, 16 KiB pieces inside 4 MiB objects with exact 1_416-byte pre-order Bao proofs, and non-leaf-aligned keyed slices carrying exact boundary witnesses.
/// Arrange: CtMerkleHashingConcrete, 0-byte, 4 MiB (1_024-leaf) public object, and 10_000-byte keyed object.
/// Act: commit each object with outboard, extract verified slices (0-byte, 16 KiB aligned at 64 KiB inside 4 MiB, and non-leaf-aligned [1_000..5_500) keyed), and verify each proof via VerifySliceProof.
/// Assert: 16 KiB/4 MiB proof_bytes.len() == 1_416, non-leaf-aligned slice carries leading_leaf_prefix_bytes.len() == 1_000 and trailing_leaf_suffix_bytes.len() == 2_692, and every verified_bytes output matches exact source bytes.
#[test]
fn extract_and_verify_slice_cover_zero_4mib_1416b_proof_and_keyed_non_aligned_witnesses() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let public_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    // Act & Assert — 0. 0-byte root-leaf round-trip
    let zero_input = make_byte_input(HashingByteInputRole::AsServedPlaintext, 4_096, Vec::new());
    let HashingOutput::CommitMerkle {
        root: root_zero,
        outboard: Some(ob_zero),
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::CommitMerkle {
            target_root_form: public_form,
            emit_outboard: true,
        },
        HashingInput::CommitMerkle {
            payload_bytes: zero_input.clone(),
            verification_secret: None,
        },
    )
    .expect("0-byte commit must succeed")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: slice_zero,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 4_096,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: zero_input,
            outboard: ob_zero,
            slice_range: make_range(4_096, 0, 0),
            verification_secret: None,
        },
    )
    .expect("0-byte slice extraction must succeed")
    else {
        panic!("expected ExtractVerifiedSlice");
    };
    let HashingOutput::VerifySliceProof {
        verified_bytes: verified_zero,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 4_096,
        },
        HashingInput::VerifySliceProof {
            expected_root: root_zero,
            candidate_slice: slice_zero,
            verification_secret: None,
        },
    )
    .expect("0-byte slice verification must succeed")
    else {
        panic!("expected VerifySliceProof");
    };
    let decoded_vb_zero = verified_zero
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_zero.form(),
        })
        .expect("0-byte verified bytes decode");
    assert!(matches!(
        decoded_vb_zero.view,
        HashingVerifiedBytesView::PlaintextPublic { ref verified_bytes, .. }
            if verified_bytes.is_empty()
    ));

    // 1. 4 MiB object -> 16 KiB piece at 64 KiB => exact 1_416-byte proof
    let four_mib = deterministic_pattern(4 * 1_024 * 1_024, 0x3A);
    let four_mib_input = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        4 * 1_024 * 1_024,
        four_mib.clone(),
    );
    let HashingOutput::CommitMerkle {
        root: root_4m,
        outboard: Some(ob_4m),
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::CommitMerkle {
            target_root_form: public_form,
            emit_outboard: true,
        },
        HashingInput::CommitMerkle {
            payload_bytes: four_mib_input.clone(),
            verification_secret: None,
        },
    )
    .expect("4 MiB commit must succeed")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: slice_16k,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 16_384,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: four_mib_input,
            outboard: ob_4m,
            slice_range: make_range(16_384, 65_536, 16_384),
            verification_secret: None,
        },
    )
    .expect("16 KiB/4 MiB slice extraction must succeed")
    else {
        panic!("expected ExtractVerifiedSlice");
    };
    let decoded_slice_16k = slice_16k
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice_16k.form(),
        })
        .expect("16 KiB slice decodes");
    assert_eq!(decoded_slice_16k.view.proof_bytes.len(), 1_416);
    assert!(decoded_slice_16k.view.leading_leaf_prefix_bytes.is_empty());
    assert!(decoded_slice_16k.view.trailing_leaf_suffix_bytes.is_empty());

    let HashingOutput::VerifySliceProof {
        verified_bytes: verified_16k,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 16_384,
        },
        HashingInput::VerifySliceProof {
            expected_root: root_4m,
            candidate_slice: slice_16k,
            verification_secret: None,
        },
    )
    .expect("16 KiB/4 MiB slice verification must succeed")
    else {
        panic!("expected VerifySliceProof");
    };
    let decoded_vb_16k = verified_16k
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_16k.form(),
        })
        .expect("verified bytes decode");
    assert!(matches!(
        decoded_vb_16k.view,
        HashingVerifiedBytesView::PlaintextPublic { ref verified_bytes, .. }
            if verified_bytes.as_slice() == &four_mib[65_536..81_920]
    ));

    // 2. Keyed non-leaf-aligned [1_000..5_500) on 10_000-byte object
    let keyed_obj = deterministic_pattern(10_000, 0x8B);
    let keyed_input = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        16_384,
        keyed_obj.clone(),
    );
    let keyed_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::EvmAbi,
        0x5E,
    );
    let HashingOutput::CommitMerkle {
        root: keyed_root,
        outboard: Some(keyed_ob),
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            emit_outboard: true,
        },
        HashingInput::CommitMerkle {
            payload_bytes: keyed_input.clone(),
            verification_secret: Some(keyed_secret.clone()),
        },
    )
    .expect("keyed commit must succeed")
    else {
        panic!("expected CommitMerkle");
    };
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: keyed_slice,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 8_192,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: keyed_input,
            outboard: keyed_ob,
            slice_range: make_range(8_192, 1_000, 4_500),
            verification_secret: Some(keyed_secret.clone()),
        },
    )
    .expect("keyed non-aligned extract must succeed")
    else {
        panic!("expected ExtractVerifiedSlice");
    };
    let decoded_keyed_slice = keyed_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: keyed_slice.form(),
        })
        .expect("keyed slice decodes");
    assert_eq!(
        decoded_keyed_slice.view.leading_leaf_prefix_bytes.len(),
        1_000
    );
    assert_eq!(
        decoded_keyed_slice.view.trailing_leaf_suffix_bytes.len(),
        2_692
    );
    let HashingOutput::VerifySliceProof {
        verified_bytes: keyed_verified,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 8_192,
        },
        HashingInput::VerifySliceProof {
            expected_root: keyed_root,
            candidate_slice: keyed_slice,
            verification_secret: Some(keyed_secret),
        },
    )
    .expect("keyed non-aligned verify must succeed")
    else {
        panic!("expected VerifySliceProof");
    };
    let decoded_keyed_vb = keyed_verified
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: keyed_verified.form(),
        })
        .expect("keyed verified bytes decode");
    assert!(matches!(
        decoded_keyed_vb.view,
        HashingVerifiedBytesView::PlaintextKeyed { ref verified_bytes, .. }
            if verified_bytes.as_slice() == &keyed_obj[1_000..5_500]
    ));
} // extract_and_verify_slice_cover_zero_4mib_1416b_proof_and_keyed_non_aligned_witnesses

/// Covers: CR-02@v2, EC-02, BRANCH-EXTRACT-SLICE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-VERIFY-SLICE-RECEIPT-BOUND-OR-ENGINE-REFUSED@v2
/// Contract: ExtractVerifiedSlice refuses malformed outboards and out-of-bounds ranges, and VerifySliceProof refuses malformed roots/slices, slices exceeding plan max_slice_bytes (SliceLengthExceedsBound), corrupted boundary witnesses, wrong keyed secrets, and mismatched expected roots.
/// Arrange: CtMerkleHashingConcrete, committed keyed object and extracted non-leaf-aligned slice, malformed outboard/root/slice receipts, tampered boundary witness, wrong secret, and a lower max_slice_bytes bound.
/// Act: invoke ExtractVerifiedSlice and VerifySliceProof across all refusal cases.
/// Assert: every refusal returns ValueRefusal downcasting to the exact expected CtMerkleError variant.
#[test]
fn extract_and_verify_slice_refuse_malformed_bounds_tampering_and_wrong_key() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let mut runner = TestRunner::deterministic();
    let mut bad_ob_tree =
        arb_malformed_merkle_outboard_product(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("malformed outboard tree");
    while bad_ob_tree.simplify() {}
    let malformed_ob = bad_ob_tree.current();

    let mut bad_root_tree = arb_malformed_merkle_root_product(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    })
    .new_tree(&mut runner)
    .expect("malformed root tree");
    while bad_root_tree.simplify() {}
    let malformed_root: MerkleRootProduct = bad_root_tree.current();

    let mut bad_slice_tree =
        arb_malformed_merkle_verified_slice_product(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("malformed slice tree");
    while bad_slice_tree.simplify() {}
    let malformed_slice = bad_slice_tree.current();

    let obj_bytes = deterministic_pattern(9_000, 0x2F);
    let obj_prod = make_byte_input(HashingByteInputRole::AsServedPlaintext, 16_384, obj_bytes);
    let secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x11,
    );
    let wrong_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x99,
    );
    let HashingOutput::CommitMerkle {
        root: valid_root,
        outboard: Some(valid_ob),
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: true,
        },
        HashingInput::CommitMerkle {
            payload_bytes: obj_prod.clone(),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect("valid commit")
    else {
        panic!("expected CommitMerkle");
    };
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: valid_slice,
    } = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 8_192,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: obj_prod.clone(),
            outboard: valid_ob.clone(),
            slice_range: make_range(8_192, 100, 4_500),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect("valid extract")
    else {
        panic!("expected ExtractVerifiedSlice");
    };

    // Act & Assert — ExtractVerifiedSlice malformed outboard + out-of-bounds range
    let err_bad_ob = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 4_096,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: make_byte_input(
                HashingByteInputRole::AsServedPlaintext,
                8_192,
                vec![1; 100],
            ),
            outboard: malformed_ob,
            slice_range: make_range(4_096, 0, 100),
            verification_secret: None,
        },
    )
    .expect_err("malformed outboard must fail");
    let _ = assert_member_value_refusal_with_recovery(err_bad_ob, Vec::new(), |ct_err| {
        assert!(matches!(
            ct_err,
            CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_))
        ));
    });

    let err_oob = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 8_192,
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: obj_prod,
            outboard: valid_ob,
            slice_range: make_range(8_192, 8_500, 1_000),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect_err("out-of-bounds slice range must fail");
    assert_member_value_refusal(
        err_oob,
        &CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: 9_000,
            slice_start: 8_500,
            slice_byte_length: 1_000,
        },
    );

    // VerifySliceProof: malformed root, max_slice_bytes bound, tampered witness, wrong secret
    let err_bad_root = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 8_192,
        },
        HashingInput::VerifySliceProof {
            expected_root: malformed_root,
            candidate_slice: malformed_slice,
            verification_secret: None,
        },
    )
    .expect_err("malformed root must fail");
    let _ = assert_member_value_refusal_with_recovery(err_bad_root, Vec::new(), |ct_err| {
        assert!(matches!(
            ct_err,
            CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_))
        ));
    });

    let err_bound = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 4_096,
        },
        HashingInput::VerifySliceProof {
            expected_root: valid_root.clone(),
            candidate_slice: valid_slice.clone(),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect_err("slice exceeding plan max_slice_bytes must fail");
    assert_member_value_refusal(
        err_bound,
        &CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: 4_096,
            actual_slice_bytes: 4_500,
        },
    );

    let err_wrong_secret = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 8_192,
        },
        HashingInput::VerifySliceProof {
            expected_root: valid_root.clone(),
            candidate_slice: valid_slice.clone(),
            verification_secret: Some(wrong_secret),
        },
    )
    .expect_err("wrong keyed verification secret must fail");
    assert_member_value_refusal(
        err_wrong_secret,
        &CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: 9_000,
            slice_start: 100,
            slice_byte_length: 4_500,
        },
    );

    let mut tampered_view = valid_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: valid_slice.form(),
        })
        .expect("decode valid slice")
        .view;
    tampered_view.leading_leaf_prefix_bytes[0] ^= 0xFF;
    let tampered_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: valid_slice.form(),
            view: tampered_view,
        })
        .expect("re-encode tampered boundary witness");
    let err_tampered = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 8_192,
        },
        HashingInput::VerifySliceProof {
            expected_root: valid_root,
            candidate_slice: tampered_slice,
            verification_secret: Some(secret),
        },
    )
    .expect_err("tampered boundary witness must fail authentication");
    assert_member_value_refusal(
        err_tampered,
        &CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: 9_000,
            slice_start: 100,
            slice_byte_length: 4_500,
        },
    );
} // extract_and_verify_slice_refuse_malformed_bounds_tampering_and_wrong_key
