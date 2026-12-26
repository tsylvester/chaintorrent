//! Unit tests proving `VerifyOutboard` capacity/length/header refusals, constant-time parent/leaf/root tampering
//! refusals, and unkeyed/keyed verification success for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleTreeCompressionMode,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleVerifiedOutboardSummary, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleVerifyOutboardPayloadOverrides,
    ExecuteCtMerkleTreeEngineDepsOverrides, ExecuteCtMerkleTreeEngineParamsOverrides,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_verify_outboard_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;
use super::test_outboard::run_build_outboard;

/// Covers: CR-02@v2, EC-02, BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED
/// Contract: VerifyOutboard refuses outboard_bytes exceeding CT_MERKLE_MAX_OUTBOARD_BYTES, total_byte_length exceeding capacity, object length mismatch, outboard byte length mismatch, and mismatched u64le outboard header prefix.
/// Arrange: valid 2-leaf built outboard plus mutations targeting oversized outboard, oversized total_byte_length, truncated object_bytes, truncated outboard_bytes, and mutated u64le header prefix.
/// Act: dispatch each invalid VerifyOutboard payload through execute_ct_merkle_tree_engine.
/// Assert: every case returns the exact expected CtMerkleError variant and fields.
#[test]
fn verify_outboard_refuses_capacity_length_and_header_prefix_violations() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let object_bytes = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES, 0x22);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &object_bytes,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let oversized_outboard = vec![0_u8; CT_MERKLE_MAX_OUTBOARD_BYTES + 1];
    let oversized_total_bytes = 16_377_u64 * u64::try_from(CT_MERKLE_LEAF_BYTES).expect("fits");
    let expected_oversized_outboard = 16_376_usize * CT_MERKLE_PARENT_NODE_BYTES + 8;
    let truncated_outboard = built.outboard_bytes[..built.outboard_bytes.len() - 4].to_vec();
    let mut bad_header_outboard = built.outboard_bytes.clone();
    bad_header_outboard[..8].copy_from_slice(&9_999_u64.to_le_bytes());

    let cases = [
        (
            "BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED: outboard_exceeds_capacity",
            build_ct_merkle_verify_outboard_payload(
                None,
                &object_bytes,
                &oversized_outboard,
                CtMerkleVerifyOutboardPayloadOverrides {
                    expected_root: Some(built.root),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
                actual_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES + 1,
            }),
        ),
        (
            "BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED: total_byte_length_exceeds_capacity",
            build_ct_merkle_verify_outboard_payload(
                None,
                &object_bytes,
                &built.outboard_bytes,
                CtMerkleVerifyOutboardPayloadOverrides {
                    expected_root: Some(built.root),
                    total_byte_length: Some(oversized_total_bytes),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
                actual_outboard_bytes: expected_oversized_outboard,
            }),
        ),
        (
            "BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED: object_length_mismatch",
            build_ct_merkle_verify_outboard_payload(
                None,
                &object_bytes[..100],
                &built.outboard_bytes,
                CtMerkleVerifyOutboardPayloadOverrides {
                    expected_root: Some(built.root),
                    total_byte_length: Some(built.total_byte_length),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: built.total_byte_length,
                actual_object_bytes: 100,
            }),
        ),
        (
            "BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED: outboard_byte_length_mismatch",
            build_ct_merkle_verify_outboard_payload(
                None,
                &object_bytes,
                &truncated_outboard,
                CtMerkleVerifyOutboardPayloadOverrides {
                    expected_root: Some(built.root),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: built.total_byte_length,
                expected_outboard_bytes: built.outboard_bytes.len(),
                actual_outboard_bytes: truncated_outboard.len(),
            }),
        ),
        (
            "BRANCH-VERIFY-OUTBOARD-LENGTH-OR-CAPACITY-REFUSED: outboard_header_prefix_mismatch",
            build_ct_merkle_verify_outboard_payload(
                None,
                &object_bytes,
                &bad_header_outboard,
                CtMerkleVerifyOutboardPayloadOverrides {
                    expected_root: Some(built.root),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: 9_999,
                actual_object_bytes: built.total_byte_length,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // verify_outboard_refuses_capacity_length_and_header_prefix_violations

/// Covers: CR-02@v2, EC-02, BRANCH-VERIFY-OUTBOARD-CHAINING-OR-ROOT-MISMATCH
/// Contract: VerifyOutboard refuses corrupted internal parent nodes or leaf bytes with OutboardParentChainingMismatch and refuses wrong expected_root (single-leaf and multi-leaf) or wrong keyed secret with OutboardRootMismatch.
/// Arrange: valid 0-byte, 3-leaf unkeyed, and single-leaf keyed outboards with tampered parent node index 1, tampered leaf byte, wrong expected_root, and wrong keyed secret.
/// Act: dispatch each tampered VerifyOutboard payload through execute_ct_merkle_tree_engine.
/// Assert: parent and leaf tamper return OutboardParentChainingMismatch with exact parent_node_index and total_parent_nodes, while wrong expected_root and wrong keyed secret return OutboardRootMismatch.
#[test]
fn verify_outboard_refuses_parent_chaining_leaf_and_root_tampering() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let wrong_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xEE; 64]),
    });
    let built_empty = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            b"",
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let three_obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES + 500, 0x45);
    let built_three = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &three_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let mut tampered_parent_1 = built_three.outboard_bytes.clone();
    tampered_parent_1[8 + CT_MERKLE_PARENT_NODE_BYTES] ^= 0x01;
    let mut tampered_leaf_0 = three_obj.clone();
    tampered_leaf_0[12] ^= 0x80;

    let verification_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
    };
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        ..Default::default()
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        secret_bytes: Some(vec![0x22; CT_MERKLE_VERIFICATION_SECRET_BYTES]),
    });
    let single_obj = deterministic_pattern(512, 0x61);
    let built_single_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret_a),
            &single_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    // Act
    let empty_wrong_root = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            b"",
            &built_empty.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(wrong_root),
                ..Default::default()
            },
        )),
    );
    let multi_wrong_root = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            &three_obj,
            &built_three.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(wrong_root),
                ..Default::default()
            },
        )),
    );
    let parent_1_tamper = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            &three_obj,
            &tampered_parent_1,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(built_three.root),
                ..Default::default()
            },
        )),
    );
    let leaf_0_tamper = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            &tampered_leaf_0,
            &built_three.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(built_three.root),
                ..Default::default()
            },
        )),
    );
    let wrong_key_single = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            Some(&secret_b),
            &single_obj,
            &built_single_keyed.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                expected_root: Some(built_single_keyed.root),
                ..Default::default()
            },
        )),
    );

    // Assert
    assert_eq!(
        empty_wrong_root,
        Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: 0,
        })
    );
    assert_eq!(
        multi_wrong_root,
        Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: built_three.total_byte_length,
        })
    );
    assert_eq!(
        parent_1_tamper,
        Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: 1,
            total_parent_nodes: 2,
        })
    );
    assert_eq!(
        leaf_0_tamper,
        Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: 1,
            total_parent_nodes: 2,
        })
    );
    assert_eq!(
        wrong_key_single,
        Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: 512,
        })
    );
} // verify_outboard_refuses_parent_chaining_leaf_and_root_tampering

/// Covers: CR-02@v2, SW-04, BRANCH-VERIFY-OUTBOARD-SUCCESS
/// Contract: VerifyOutboard authenticates valid 0-byte, single-leaf, and multi-leaf objects and outboards under both UnkeyedCshake256_512 and KeyedKmac256_512, returning exact CtMerkleVerifiedOutboardSummary counts.
/// Arrange: valid built outboards for 0-byte unkeyed, 5-leaf non-power-of-two unkeyed (4 * 4096 + 777 B), and 3-leaf keyed objects.
/// Act: dispatch VerifyOutboard for each built pair.
/// Assert: every call returns Ok(VerifiedOutboard) with exact root, total_byte_length, total_leaf_count, and verified_parent_nodes.
#[test]
fn verify_outboard_authenticates_zero_byte_and_multi_leaf_unkeyed_and_keyed_trees() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });
    let five_obj = deterministic_pattern(4 * CT_MERKLE_LEAF_BYTES + 777, 0x19);
    let three_obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES + 123, 0x5C);
    let built_empty = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            b"",
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_five = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &five_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let built_three_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &three_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    // Act
    let verified_empty = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            b"",
            &built_empty.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(built_empty.root),
                ..Default::default()
            },
        )),
    );
    let verified_five = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            &five_obj,
            &built_five.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                expected_root: Some(built_five.root),
                ..Default::default()
            },
        )),
    );
    let verified_three_keyed = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            Some(&secret),
            &three_obj,
            &built_three_keyed.outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides {
                compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                expected_root: Some(built_three_keyed.root),
                ..Default::default()
            },
        )),
    );

    // Assert
    assert_eq!(
        verified_empty,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
            CtMerkleVerifiedOutboardSummary {
                root: built_empty.root,
                total_byte_length: 0,
                total_leaf_count: 1,
                verified_parent_nodes: 0,
            }
        ))
    );
    assert_eq!(
        verified_five,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
            CtMerkleVerifiedOutboardSummary {
                root: built_five.root,
                total_byte_length: built_five.total_byte_length,
                total_leaf_count: 5,
                verified_parent_nodes: 4,
            }
        ))
    );
    assert_eq!(
        verified_three_keyed,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
            CtMerkleVerifiedOutboardSummary {
                root: built_three_keyed.root,
                total_byte_length: built_three_keyed.total_byte_length,
                total_leaf_count: 3,
                verified_parent_nodes: 2,
            }
        ))
    );
} // verify_outboard_authenticates_zero_byte_and_multi_leaf_unkeyed_and_keyed_trees
