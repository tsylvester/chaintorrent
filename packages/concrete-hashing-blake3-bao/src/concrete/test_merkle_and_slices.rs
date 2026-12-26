//! Known-answer BLAKE3/Bao vector tests and unkeyed Merkle commitment, slice extraction, and slice
//! verification tests for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingByteInputRole, HashingInput, HashingOutput,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeView, HashingStagePlanParams, HashingVerifiedBytesView,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, CommitmentSchemeId,
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRootForm, MerkleRootView,
};

use super::test::{build_test_member, make_byte_input, test_idempotency_key};

fn hex_to_bytes32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0_u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).expect("valid ASCII hex");
        out[idx] = u8::from_str_radix(pair, 16).expect("valid hex byte");
    }
    out
}

/// Official BLAKE3-256 known-answer root for `b""` (BLAKE3 specification test vector 0).
const BLAKE3_EMPTY_HASH_HEX: &str =
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

/// Official BLAKE3-256 known-answer root for `b"abc"`.
const BLAKE3_ABC_HASH_HEX: &str =
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

pub(super) fn verified_bytes_slice(view: &HashingVerifiedBytesView) -> &[u8] {
    match view {
        HashingVerifiedBytesView::PlaintextPublic { verified_bytes, .. }
        | HashingVerifiedBytesView::PlaintextKeyed { verified_bytes, .. }
        | HashingVerifiedBytesView::Ciphertext { verified_bytes, .. }
        | HashingVerifiedBytesView::Sidecar { verified_bytes, .. } => verified_bytes.as_slice(),
    }
}

pub(super) fn make_range(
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
    .expect("valid HashingSliceRangeProduct")
}

/// Covers: CR-02@v2, CR-11, E93, BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS@v2, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-SUCCESS@v2, BRANCH-INVOKE-VERIFY-SLICE-PROOF-SUCCESS@v2
/// Contract: CommitMerkle produces official BLAKE3/Bao roots zero-right-padded to 64 bytes for 0-byte, "abc", and multi-leaf payloads, supports PlaintextAbsent, and round-trips ExtractVerifiedSlice and VerifySliceProof including 0-byte root-leaf and non-leaf-aligned slices.
/// Arrange: Blake3Bao HashingCallMember and 0-byte, "abc", and 3_000-byte payloads across Ciphertext, Sidecar, and PlaintextAbsent.
/// Act: commit each payload, extract leaf-aligned and non-leaf-aligned slices, and verify each slice proof against its committed root.
/// Assert: 0-byte and "abc" roots match official BLAKE3 known-answer vectors with 32 zero tail bytes, PlaintextAbsent emits PlaintextAbsent with None outboard, and verified slice bytes equal exact source ranges.
#[test]
fn commit_extract_and_verify_unkeyed_bao_known_answer_and_boundary_slices() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();

    // Act & Assert — 1. PlaintextAbsent
    let pt_bytes = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        64,
        b"ignored".to_vec(),
    );
    let HashingOutput::CommitMerkle {
        root: absent_root,
        outboard: absent_outboard,
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextAbsent {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: pt_bytes,
                    verification_secret: None,
                }),
            },
        )
        .expect("PlaintextAbsent commit succeeds")
    else {
        panic!("expected CommitMerkle output");
    };
    assert!(absent_outboard.is_none());
    let absent_view = absent_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: absent_root.form(),
        })
        .expect("absent root decodes")
        .view;
    assert_eq!(absent_view, MerkleRootView::PlaintextAbsent);

    // 2. 0-byte Ciphertext known-answer root + (0, 0) root-leaf slice round-trip
    let empty_ct = make_byte_input(HashingByteInputRole::EncryptedPayload, 64, Vec::new());
    let ct_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let HashingOutput::CommitMerkle {
        root: empty_root,
        outboard: Some(empty_outboard),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: ct_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: empty_ct.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect("0-byte commit succeeds")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let MerkleRootView::Ciphertext { root: empty_mr, .. } = empty_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_form,
        })
        .expect("empty root decodes")
        .view
    else {
        panic!("expected Ciphertext root view");
    };
    assert_eq!(
        &empty_mr.as_bytes()[..BLAKE3_BAO_CHAINING_VALUE_BYTES],
        &hex_to_bytes32(BLAKE3_EMPTY_HASH_HEX)
    );
    assert_eq!(
        &empty_mr.as_bytes()[BLAKE3_BAO_CHAINING_VALUE_BYTES..MERKLE_ROOT_BYTE_LENGTH],
        &[0_u8; 32]
    );
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: empty_slice,
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 1_024,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: empty_ct,
                    outboard: empty_outboard,
                    slice_range: make_range(1_024, 0, 0),
                    verification_secret: None,
                }),
            },
        )
        .expect("0-byte slice extract succeeds")
    else {
        panic!("expected ExtractVerifiedSlice output");
    };
    let HashingOutput::VerifySliceProof {
        verified_bytes: verified_empty,
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 1_024,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: empty_root,
                    candidate_slice: empty_slice,
                    verification_secret: None,
                }),
            },
        )
        .expect("0-byte slice verify succeeds")
    else {
        panic!("expected VerifySliceProof output");
    };
    let decoded_empty = verified_empty
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_empty.form(),
        })
        .expect("verified empty bytes decode");
    assert_eq!(verified_bytes_slice(&decoded_empty.view), b"");

    // 3. "abc" Sidecar known-answer root
    let abc_sidecar = make_byte_input(HashingByteInputRole::HeaderSidecar, 64, b"abc".to_vec());
    let sc_form = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let HashingOutput::CommitMerkle { root: abc_root, .. } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: sc_form,
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: abc_sidecar,
                    verification_secret: None,
                }),
            },
        )
        .expect("abc sidecar commit succeeds")
    else {
        panic!("expected CommitMerkle output");
    };
    let MerkleRootView::Sidecar { root: abc_mr, .. } = abc_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: sc_form,
        })
        .expect("abc root decodes")
        .view
    else {
        panic!("expected Sidecar root view");
    };
    assert_eq!(
        &abc_mr.as_bytes()[..32],
        &hex_to_bytes32(BLAKE3_ABC_HASH_HEX)
    );
    assert_eq!(&abc_mr.as_bytes()[32..], &[0_u8; 32]);

    // 4. Multi-leaf (3 * 1024 + 37 = 3109 bytes) non-leaf-aligned slice across leaves 0..=2
    let multi_payload: Vec<u8> = (0..(BLAKE3_BAO_1K_LEAF_BYTES * 3 + 37))
        .map(|i| u8::try_from((i * 29 + 7) & 0xFF).expect("byte"))
        .collect();
    let multi_input = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        4_096,
        multi_payload.clone(),
    );
    let HashingOutput::CommitMerkle {
        root: multi_root,
        outboard: Some(multi_outboard),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: ct_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: multi_input.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect("multi-leaf commit succeeds")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let decoded_ob = multi_outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: multi_outboard.form(),
        })
        .expect("outboard decodes")
        .view;
    assert_eq!(decoded_ob.outboard_bytes.len(), 8 + 3 * 64);

    let slice_start: u64 = 513;
    let slice_len: u32 = 2_000;
    let HashingOutput::ExtractVerifiedSlice { verified_slice } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: multi_input,
                    outboard: multi_outboard,
                    slice_range: make_range(4_096, slice_start, slice_len),
                    verification_secret: None,
                }),
            },
        )
        .expect("multi-leaf non-aligned extract succeeds")
    else {
        panic!("expected ExtractVerifiedSlice output");
    };
    let slice_view = verified_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: verified_slice.form(),
        })
        .expect("slice decodes")
        .view;
    assert_eq!(slice_view.leading_leaf_prefix_bytes.len(), 513);
    assert_eq!(slice_view.slice_bytes, multi_payload[513..2513]);
    assert_eq!(slice_view.trailing_leaf_suffix_bytes.len(), 3 * 1024 - 2513);

    let HashingOutput::VerifySliceProof { verified_bytes } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                    expected_root: multi_root,
                    candidate_slice: verified_slice,
                    verification_secret: None,
                }),
            },
        )
        .expect("multi-leaf non-aligned verify succeeds")
    else {
        panic!("expected VerifySliceProof output");
    };
    let verified_view = verified_bytes
        .decode_receipt(DecodeHashingVerifiedBytesParams {
            accepted_form: verified_bytes.form(),
        })
        .expect("verified bytes decode")
        .view;
    // Assert
    assert_eq!(
        verified_bytes_slice(&verified_view),
        &multi_payload[513..2513]
    );
} // commit_extract_and_verify_unkeyed_bao_known_answer_and_boundary_slices
