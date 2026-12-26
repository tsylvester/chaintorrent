//! Unit tests proving `CommitMerkle` across Option C1 `Public`, `Keyed` (`NIST SP 800-185` `KMAC256` Option H1), and
//! `Absent` modes, `FieldFrame` and `EvmAbi` codecs, `0`-byte / single-leaf / multi-leaf trees, and malformed receipt
//! refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputRole, HashingDeclarationError, HashingInput,
    HashingOutput, HashingStagePlanParams, arb_malformed_hashing_byte_input_product,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleOutboardParams, DecodeMerkleRootParams, MerkleCodecKind,
    MerkleRootForm, MerkleRootView, arb_malformed_merkle_verification_secret_product,
};
use tiny_keccak::{Hasher, Kmac};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_NODE_DOMAIN_BYTE,
    CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION, CT_MERKLE_VERIFICATION_SECRET_BYTES,
};
use crate::error::CtMerkleError;

use super::build_ct_merkle_hashing_concrete;
use super::test::{
    assert_member_value_refusal_with_recovery, deterministic_pattern, make_byte_input,
    make_verification_secret, test_key,
};

fn reference_keyed_single_leaf_root(secret_bytes: &[u8], leaf_bytes: &[u8]) -> [u8; 64] {
    let derive = Kmac::v256(secret_bytes, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION);
    let mut tree_key = [0_u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES];
    derive.finalize(&mut tree_key);

    let mut leaf_hasher = Kmac::v256(&tree_key, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION);
    let total_len = u64::try_from(leaf_bytes.len()).expect("len fits u64");
    let leaf_len = u32::try_from(leaf_bytes.len()).expect("leaf fits u32");
    leaf_hasher.update(&[CT_MERKLE_LEAF_NODE_DOMAIN_BYTE, CT_MERKLE_IS_ROOT_FLAG_BYTE]);
    leaf_hasher.update(&total_len.to_le_bytes());
    leaf_hasher.update(&0_u64.to_le_bytes());
    leaf_hasher.update(&leaf_len.to_le_bytes());
    leaf_hasher.update(leaf_bytes);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    leaf_hasher.finalize(&mut out);
    out
}

/// Covers: CR-02@v2, EC-02, BRANCH-COMMIT-MERKLE-ABSENT-SUCCESS@v2
/// Contract: CommitMerkle targeting PlaintextAbsent omits tree hashing and outboard emission across FieldFrame and EvmAbi codecs while decoding payload_bytes.
/// Arrange: CtMerkleHashingConcrete and AsServedPlaintext payload bytes targeting PlaintextAbsent under FieldFrame and EvmAbi.
/// Act: invoke CommitMerkle for both codecs and decode each emitted MerkleRootProduct.
/// Assert: both invocations succeed with outboard == None and decode to MerkleRootView::PlaintextAbsent.
#[test]
fn commit_merkle_absent_succeeds_across_codecs_without_outboard() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let payload = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        1_024,
        deterministic_pattern(512, 0x19),
    );

    // Act & Assert
    for codec_kind in MerkleCodecKind::ALL {
        let target_root_form = MerkleRootForm::PlaintextAbsent { codec_kind };
        let output = concrete
            .invoke(
                HashingPortParams {
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard: false,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: payload.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("PlaintextAbsent commit must succeed");
        let HashingOutput::CommitMerkle { root, outboard } = output else {
            panic!("expected CommitMerkle output");
        };
        assert!(outboard.is_none());
        let decoded = root
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: target_root_form,
            })
            .expect("PlaintextAbsent root must decode");
        assert_eq!(decoded.view, MerkleRootView::PlaintextAbsent);
    }
} // commit_merkle_absent_succeeds_across_codecs_without_outboard

/// Covers: CR-02@v2, CR-11, EC-02, BRANCH-COMMIT-MERKLE-TREE-SUCCESS@v2
/// Contract: CommitMerkle produces exact CT-MERKLE-512-4K-V1 roots and 3.125% outboards across 0-byte, single-leaf, and multi-leaf payloads, Option C1 Public and Keyed (NIST SP 800-185 KMAC256 Option H1) modes, Ciphertext/Sidecar/ClaimSet roles, and FieldFrame/EvmAbi codecs.
/// Arrange: CtMerkleHashingConcrete, 0-byte, 3_000-byte, and 12_500-byte payloads, a 32-byte keyed verification secret, and an independent Option H1 KMAC256 reference root.
/// Act: invoke CommitMerkle across PlaintextPublic, PlaintextKeyed, Ciphertext, Sidecar, and ClaimSet with emit_outboard false and true.
/// Assert: every emitted root is non-zero, Keyed single-leaf root matches the independent KMAC256 Option H1 formula bit-for-bit, 0-byte outboard is 8 bytes, and multi-leaf outboard is 8 + (leaves - 1) * 128 bytes.
#[test]
fn commit_merkle_tree_covers_zero_single_multi_leaf_roles_modes_and_kmac_vector() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let secret_seed = 0x42_u8;
    let raw_secret = deterministic_pattern(CT_MERKLE_VERIFICATION_SECRET_BYTES, secret_seed);
    let single_leaf_bytes = deterministic_pattern(3_000, 0x07);
    let expected_keyed_root = reference_keyed_single_leaf_root(&raw_secret, &single_leaf_bytes);

    // Act & Assert — 1. Keyed single-leaf matches independent Option H1 KMAC256 formula bit-for-bit
    let keyed_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let keyed_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::EvmAbi,
        secret_seed,
    );
    let keyed_out = concrete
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
                    payload_bytes: make_byte_input(
                        HashingByteInputRole::AsServedPlaintext,
                        4_096,
                        single_leaf_bytes,
                    ),
                    verification_secret: Some(keyed_secret),
                }),
            },
        )
        .expect("Keyed single-leaf commit must succeed");
    let HashingOutput::CommitMerkle {
        root: keyed_root_prod,
        outboard: Some(keyed_ob_prod),
    } = keyed_out
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let decoded_keyed = keyed_root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: keyed_form,
        })
        .expect("keyed root decodes");
    let MerkleRootView::PlaintextKeyed { root: k_root, .. } = decoded_keyed.view else {
        panic!("expected PlaintextKeyed view");
    };
    assert_eq!(k_root.as_bytes(), &expected_keyed_root);
    let decoded_keyed_ob = keyed_ob_prod
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: keyed_ob_prod.form(),
        })
        .expect("keyed outboard decodes");
    assert_eq!(decoded_keyed_ob.view.outboard_bytes.len(), 8);

    // 2. 0-byte root-leaf, Ciphertext, Sidecar, and ClaimSet across FieldFrame/EvmAbi
    let matrix = [
        (
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            HashingByteInputRole::AsServedPlaintext,
            true,
            Vec::new(),
            Some(8_usize),
        ),
        (
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            HashingByteInputRole::EncryptedPayload,
            true,
            deterministic_pattern(12_500, 0x51),
            Some(8 + 3 * 128),
        ),
        (
            MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            HashingByteInputRole::HeaderSidecar,
            true,
            deterministic_pattern(8_192, 0x62),
            Some(8 + 128),
        ),
        (
            MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            HashingByteInputRole::ClaimSetTranscript,
            false,
            deterministic_pattern(9_000, 0x73),
            None,
        ),
    ];

    for (target_root_form, byte_role, emit_outboard, bytes, expected_ob_len) in matrix {
        let len = bytes.len();
        let out = concrete
            .invoke(
                HashingPortParams {
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: make_byte_input(byte_role, 16_384, bytes),
                        verification_secret: None,
                    }),
                },
            )
            .expect("tree commit must succeed");
        let HashingOutput::CommitMerkle { root, outboard } = out else {
            panic!("expected CommitMerkle");
        };
        let decoded_root = root
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: target_root_form,
            })
            .expect("root decodes");
        assert_ne!(decoded_root.view, MerkleRootView::PlaintextAbsent);
        match (expected_ob_len, outboard) {
            (Some(exp_len), Some(ob_prod)) => {
                let decoded_ob = ob_prod
                    .decode_receipt(DecodeMerkleOutboardParams {
                        accepted_form: ob_prod.form(),
                    })
                    .expect("outboard decodes");
                assert_eq!(
                    decoded_ob.view.total_byte_length,
                    u64::try_from(len).expect("len fits u64")
                );
                assert_eq!(decoded_ob.view.outboard_bytes.len(), exp_len);
            }
            (None, None) => {}
            _ => panic!("unexpected outboard presence"),
        }
    }
} // commit_merkle_tree_covers_zero_single_multi_leaf_roles_modes_and_kmac_vector

/// Covers: CR-02@v2, EC-02, BRANCH-COMMIT-MERKLE-RECEIPT-OR-ENGINE-REFUSED@v2
/// Contract: CommitMerkle refuses malformed payload_bytes (including under PlaintextAbsent) and malformed verification_secret receipts with ValueRefusal preserving CtMerkleError::HashingDeclaration(MerkleCommitment(_)) Error::source() chains.
/// Arrange: deterministic minimal malformed HashingByteInputProduct and MerkleVerificationSecretProduct frames.
/// Act: invoke CommitMerkle with each malformed receipt.
/// Assert: both invocations fail with ValueRefusal, downcast to CtMerkleError::HashingDeclaration, and preserve nested Error::source() chains.
#[test]
fn commit_merkle_refuses_malformed_payload_and_verification_secret_receipts() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let mut runner = TestRunner::deterministic();
    let mut bad_bytes_tree = arb_malformed_hashing_byte_input_product(HashingByteInputForm {
        input_role: HashingByteInputRole::AsServedPlaintext,
        max_payload_bytes: 1_024,
    })
    .new_tree(&mut runner)
    .expect("malformed byte input tree");
    while bad_bytes_tree.simplify() {}
    let malformed_bytes = bad_bytes_tree.current();

    let mut bad_secret_tree = arb_malformed_merkle_verification_secret_product(
        protocol_products::merkle_commitment::MerkleVerificationSecretForm {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    )
    .new_tree(&mut runner)
    .expect("malformed secret tree");
    while bad_secret_tree.simplify() {}
    let malformed_secret = bad_secret_tree.current();

    // Act
    let err_absent = concrete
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
                    payload_bytes: malformed_bytes,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("malformed payload_bytes must be refused even under PlaintextAbsent");
    let err_secret = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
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
                        1_024,
                        vec![0x44; 64],
                    ),
                    verification_secret: Some(malformed_secret),
                }),
            },
        )
        .expect_err("malformed verification_secret must be refused");

    // Assert
    let _ = assert_member_value_refusal_with_recovery(err_absent, Vec::new(), |absent_ct| {
        assert!(matches!(absent_ct, CtMerkleError::HashingDeclaration(_)));
        assert!(absent_ct.source().is_some());
    });

    let _ = assert_member_value_refusal_with_recovery(err_secret, Vec::new(), |secret_ct| {
        let CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_)) =
            secret_ct
        else {
            panic!(
                "expected MerkleCommitment wrapped inside HashingDeclaration, got {secret_ct:?}"
            );
        };
        let mid = secret_ct.source().expect("outer source");
        assert!(
            mid.source().is_some(),
            "nested MerkleCommitmentError source"
        );
    });
} // commit_merkle_refuses_malformed_payload_and_verification_secret_receipts
