//! Unit tests proving `AuditChallenge` relational field/geometry refusals and forged leaf/path/index/key
//! authentication refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides,
    MerkleCustodyChallengeAuditPacketViewOverrides, MerkleCustodyChallengeRequestViewOverrides,
    build_ct_merkle_512_root, build_merkle_custody_challenge_audit_packet_view,
    build_merkle_custody_challenge_request_view,
};

use crate::declaration::{
    CT_MERKLE_CHALLENGE_NONCE_BYTES, CT_MERKLE_LEAF_BYTES, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleTreeCompressionMode,
};
use crate::error::{CtMerkleChallengeField, CtMerkleError};

use super::execute_ct_merkle_tree_engine;
use super::interface::ExecuteCtMerkleTreeEnginePayload;
use super::mock::{
    CtMerkleAnswerChallengePayloadOverrides, CtMerkleAuditChallengePayloadOverrides,
    CtMerkleBuildOutboardPayloadOverrides, ExecuteCtMerkleTreeEngineDepsOverrides,
    ExecuteCtMerkleTreeEngineParamsOverrides, build_ct_merkle_answer_challenge_payload,
    build_ct_merkle_audit_challenge_payload, build_ct_merkle_build_outboard_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;
use super::test_challenge::run_answer_challenge;
use super::test_outboard::run_build_outboard;

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED
/// Contract: AuditChallenge refuses scheme/root mismatch, all-zero nonces, relational mismatches on nonce/target_root/total_byte_length/challenged_leaf_index/path header, out-of-bounds leaf index, leaf width mismatch, and path byte length mismatch.
/// Arrange: 4-leaf request and audit-packet views constructed directly via build_merkle_custody_challenge_request_view and build_merkle_custody_challenge_audit_packet_view across every relational field and geometry refusal condition.
/// Act: dispatch each invalid AuditChallenge payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn audit_challenge_refuses_every_relational_field_and_geometry_mismatch() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            challenged_leaf_index: Some(2),
            ..Default::default()
        });
    let expected_path_bytes = 8 + 2 * CT_MERKLE_PARENT_NODE_BYTES;
    let wrong_scheme_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            challenged_leaf_index: Some(2),
            ..Default::default()
        },
    );
    let zero_nonce_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenge_nonce: Some([0_u8; CT_MERKLE_CHALLENGE_NONCE_BYTES]),
            challenged_leaf_index: Some(2),
            ..Default::default()
        },
    );
    let diff_nonce_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenge_nonce: Some([0x11; CT_MERKLE_CHALLENGE_NONCE_BYTES]),
            challenged_leaf_index: Some(2),
            ..Default::default()
        },
    );
    let diff_root_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            target_root: Some(
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some([0x7E; 64]),
                })
                .into_merkle_root(),
            ),
            challenged_leaf_index: Some(2),
            ..Default::default()
        },
    );
    let diff_len_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            total_byte_length: Some(8_192),
            challenged_leaf_index: Some(2),
            ..Default::default()
        },
    );
    let diff_index_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenged_leaf_index: Some(1),
            ..Default::default()
        },
    );
    let mut bad_header_path = vec![0_u8; expected_path_bytes];
    bad_header_path[..8].copy_from_slice(&4_096_u64.to_le_bytes());
    let bad_path_header_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenged_leaf_index: Some(2),
            merkle_path_bytes: Some(bad_header_path),
            ..Default::default()
        },
    );
    let oob_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            challenged_leaf_index: Some(4),
            ..Default::default()
        });
    let oob_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenged_leaf_index: Some(4),
            ..Default::default()
        },
    );
    let short_leaf_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenged_leaf_index: Some(2),
            leaf_bytes: Some(vec![0xAB; 4_095]),
            ..Default::default()
        },
    );
    let short_path_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            challenged_leaf_index: Some(2),
            merkle_path_bytes: Some(vec![0_u8; expected_path_bytes - 1]),
            ..Default::default()
        },
    );

    let cases = [
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: packet_scheme_mismatch",
            &req,
            &wrong_scheme_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: packet_zero_nonce",
            &req,
            &zero_nonce_pkt,
            Err(CtMerkleError::AllZeroChallengeNonce),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: nonce_mismatch",
            &req,
            &diff_nonce_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::ChallengeNonce,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: target_root_mismatch",
            &req,
            &diff_root_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::TargetRoot,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: total_byte_length_mismatch",
            &req,
            &diff_len_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::TotalByteLength,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: challenged_leaf_index_mismatch",
            &req,
            &diff_index_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::ChallengedLeafIndex,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: path_header_length_mismatch",
            &req,
            &bad_path_header_pkt,
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::TotalByteLength,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: leaf_out_of_bounds",
            &oob_req,
            &oob_pkt,
            Err(CtMerkleError::ChallengeLeafOutOfBounds {
                total_byte_length: req.total_byte_length,
                total_leaf_count: 4,
                challenged_leaf_index: 4,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: leaf_length_mismatch",
            &req,
            &short_leaf_pkt,
            Err(CtMerkleError::ChallengeLeafLengthMismatch {
                challenged_leaf_index: 2,
                expected_leaf_bytes: 4_096,
                actual_leaf_bytes: 4_095,
            }),
        ),
        (
            "BRANCH-AUDIT-CHALLENGE-FIELD-OR-GEOMETRY-REFUSED: path_byte_length_mismatch",
            &req,
            &short_path_pkt,
            Err(CtMerkleError::ChallengePathByteLengthMismatch {
                total_byte_length: req.total_byte_length,
                challenged_leaf_index: 2,
                expected_path_bytes,
                actual_path_bytes: short_path_pkt.merkle_path_bytes.len(),
            }),
        ),
    ];

    for (case_name, test_req, test_pkt, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::AuditChallenge(
                build_ct_merkle_audit_challenge_payload(
                    None,
                    test_req,
                    test_pkt,
                    CtMerkleAuditChallengePayloadOverrides::default(),
                ),
            ),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // audit_challenge_refuses_every_relational_field_and_geometry_mismatch

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-AUDIT-CHALLENGE-AUTHENTICATION-FAILED
/// Contract: AuditChallenge refuses tampered leaf bytes, tampered ancestor parent nodes, swapped leaf index, and wrong keyed verification secret with ChallengeAuthenticationFailed.
/// Arrange: valid 4-leaf unkeyed and keyed (request, audit_packet) pairs with tampered leaf, tampered parent, swapped leaf index, and wrong keyed secret.
/// Act: dispatch each forged AuditChallenge payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns Err(CtMerkleError::ChallengeAuthenticationFailed) with exact total_byte_length and challenged_leaf_index.
#[test]
fn audit_challenge_refuses_forged_leaf_path_swapped_index_and_wrong_key() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(4 * CT_MERKLE_LEAF_BYTES, 0x55);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let target_merkle_root = built.root.into_merkle_root();
    let req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let pkt = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            None,
            &req,
            &obj,
            &built.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );

    let mut bad_leaf_bytes = pkt.leaf_bytes.clone();
    bad_leaf_bytes[19] ^= 0x01;
    let tampered_leaf = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            leaf_bytes: Some(bad_leaf_bytes),
            merkle_path_bytes: Some(pkt.merkle_path_bytes.clone()),
            ..Default::default()
        },
    );

    let mut bad_path_bytes = pkt.merkle_path_bytes.clone();
    bad_path_bytes[8 + 3] ^= 0x01;
    let tampered_path = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            leaf_bytes: Some(pkt.leaf_bytes.clone()),
            merkle_path_bytes: Some(bad_path_bytes),
            ..Default::default()
        },
    );

    let swapped_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(0),
            ..Default::default()
        });
    let swapped_pkt = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(0),
            leaf_bytes: Some(pkt.leaf_bytes),
            merkle_path_bytes: Some(pkt.merkle_path_bytes),
            ..Default::default()
        },
    );

    let verification_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
    };
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        ..Default::default()
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        secret_bytes: Some(vec![0x42; CT_MERKLE_VERIFICATION_SECRET_BYTES]),
    });
    let built_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret_a),
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let keyed_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(built_keyed.root.into_merkle_root()),
            total_byte_length: Some(built_keyed.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let keyed_pkt = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            Some(&secret_a),
            &keyed_req,
            &obj,
            &built_keyed.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );

    // Act
    let leaf_forged = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &req,
            &tampered_leaf,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );
    let path_forged = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &req,
            &tampered_path,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );
    let index_swapped = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &swapped_req,
            &swapped_pkt,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );
    let wrong_key = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            Some(&secret_b),
            &keyed_req,
            &keyed_pkt,
            CtMerkleAuditChallengePayloadOverrides {
                compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
            },
        )),
    );

    // Assert
    let expected_leaf_1 = Err(CtMerkleError::ChallengeAuthenticationFailed {
        total_byte_length: built.total_byte_length,
        challenged_leaf_index: 1,
    });
    assert_eq!(leaf_forged, expected_leaf_1);
    assert_eq!(path_forged, expected_leaf_1);
    assert_eq!(
        index_swapped,
        Err(CtMerkleError::ChallengeAuthenticationFailed {
            total_byte_length: built.total_byte_length,
            challenged_leaf_index: 0,
        })
    );
    assert_eq!(wrong_key, expected_leaf_1);
} // audit_challenge_refuses_forged_leaf_path_swapped_index_and_wrong_key
