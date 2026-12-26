//! Unit tests proving `AnswerChallenge` and `AuditChallenge` across `0`-byte root leaves, single-leaf objects,
//! final partial leaves, `5,256 B` `9`-level `4 KiB`-leaf interior audit packets (`1_160`-byte path + `4_096`-byte
//! leaf), unkeyed and keyed modes, and every field, geometry, and authentication refusal for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides,
    MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeRequestViewOverrides,
    MerkleRootConstructorParamsOverrides, build_ct_merkle_512_root,
    build_merkle_custody_challenge_request_view, build_merkle_root,
};

use crate::declaration::{
    CT_MERKLE_CHALLENGE_NONCE_BYTES, CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES,
    CT_MERKLE_PARENT_NODE_BYTES, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleTreeCompressionMode,
};
use crate::error::{CtMerkleChallengeField, CtMerkleError};

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleAnswerChallengePayload, CtMerkleAuditedChallengeSummary, ExecuteCtMerkleTreeEngineDeps,
    ExecuteCtMerkleTreeEngineParams, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleAnswerChallengePayloadOverrides, CtMerkleAuditChallengePayloadOverrides,
    CtMerkleBuildOutboardPayloadOverrides, ExecuteCtMerkleTreeEngineDepsOverrides,
    ExecuteCtMerkleTreeEngineParamsOverrides, build_ct_merkle_answer_challenge_payload,
    build_ct_merkle_audit_challenge_payload, build_ct_merkle_build_outboard_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;
use super::test_outboard::run_build_outboard;

pub(super) fn run_answer_challenge(
    deps: &ExecuteCtMerkleTreeEngineDeps,
    params: ExecuteCtMerkleTreeEngineParams,
    payload: CtMerkleAnswerChallengePayload<'_>,
) -> MerkleCustodyChallengeAuditPacketView {
    let ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(packet) =
        execute_ct_merkle_tree_engine(
            deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(payload),
        )
        .expect("answer challenge succeeds")
    else {
        panic!("expected AnsweredChallenge variant");
    };
    packet
}

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED
/// Contract: AnswerChallenge refuses wrong scheme or Blake3Bao1k target_root, all-zero challenge_nonce, out-of-bounds challenged_leaf_index, expected_leaf_byte_length mismatch, outboard capacity/length/header violations, and root/parent/leaf authentication mismatches.
/// Arrange: valid 4-leaf built object/outboard and matching request view, plus mutations covering every AnswerChallenge refusal arm.
/// Act: dispatch each invalid AnswerChallenge payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn answer_challenge_refuses_invalid_request_outboard_and_unauthenticated_path() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(4 * CT_MERKLE_LEAF_BYTES, 0x51);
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
    let base_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let wrong_scheme_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let blake3_root_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                bytes: None,
            })),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let zero_nonce_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            challenge_nonce: Some([0_u8; CT_MERKLE_CHALLENGE_NONCE_BYTES]),
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let oob_leaf_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(4),
            ..Default::default()
        });
    let wrong_leaf_len_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(target_merkle_root),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            expected_leaf_byte_length: Some(2_048),
            ..Default::default()
        });
    let wrong_root_req =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(
                build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                    bytes: Some([0xCC; 64]),
                })
                .into_merkle_root(),
            ),
            total_byte_length: Some(built.total_byte_length),
            challenged_leaf_index: Some(1),
            ..Default::default()
        });
    let oversized_outboard = vec![0_u8; CT_MERKLE_MAX_OUTBOARD_BYTES + 1];
    let mut bad_header = built.outboard_bytes.clone();
    bad_header[..8].copy_from_slice(&999_u64.to_le_bytes());
    let mut tampered_parent_1 = built.outboard_bytes.clone();
    tampered_parent_1[8 + CT_MERKLE_PARENT_NODE_BYTES] ^= 0x10;
    let mut tampered_leaf_1 = obj.clone();
    tampered_leaf_1[CT_MERKLE_LEAF_BYTES + 17] ^= 0x08;

    let cases = [
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: wrong_scheme",
            build_ct_merkle_answer_challenge_payload(
                None,
                &wrong_scheme_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: blake3_target_root",
            build_ct_merkle_answer_challenge_payload(
                None,
                &blake3_root_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: zero_nonce",
            build_ct_merkle_answer_challenge_payload(
                None,
                &zero_nonce_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::AllZeroChallengeNonce),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: leaf_out_of_bounds",
            build_ct_merkle_answer_challenge_payload(
                None,
                &oob_leaf_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ChallengeLeafOutOfBounds {
                total_byte_length: built.total_byte_length,
                total_leaf_count: 4,
                challenged_leaf_index: 4,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: leaf_length_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &wrong_leaf_len_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ChallengeLeafLengthMismatch {
                challenged_leaf_index: 1,
                expected_leaf_bytes: 4_096,
                actual_leaf_bytes: 2_048,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: outboard_exceeds_capacity",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &obj,
                &oversized_outboard,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::OutboardExceedsCapacity {
                max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
                actual_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES + 1,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: object_length_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &obj[..64],
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: built.total_byte_length,
                actual_object_bytes: 64,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: outboard_byte_length_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &obj,
                &built.outboard_bytes[..16],
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: built.total_byte_length,
                expected_outboard_bytes: built.outboard_bytes.len(),
                actual_outboard_bytes: 16,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: outboard_header_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &obj,
                &bad_header,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: 999,
                actual_object_bytes: built.total_byte_length,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: root_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &wrong_root_req,
                &obj,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: built.total_byte_length,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: parent_chaining_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &obj,
                &tampered_parent_1,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: 1,
                total_parent_nodes: 3,
            }),
        ),
        (
            "BRANCH-ANSWER-CHALLENGE-REQUEST-OR-OUTBOARD-REFUSED: leaf_chaining_mismatch",
            build_ct_merkle_answer_challenge_payload(
                None,
                &base_req,
                &tampered_leaf_1,
                &built.outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
            Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: 1,
                total_parent_nodes: 3,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // answer_challenge_refuses_invalid_request_outboard_and_unauthenticated_path

/// Covers: CR-02@v2, SW-04, BRANCH-ANSWER-CHALLENGE-SUCCESS, BRANCH-AUDIT-CHALLENGE-SUCCESS
/// Contract: AnswerChallenge and AuditChallenge round-trip 0-byte root leaves, final partial leaves, keyed custody challenges, and 9-level 4 KiB interior leaves producing exact 5,256-byte audit payloads (1_160-byte path + 4_096-byte leaf).
/// Arrange: 0-byte, 3-leaf partial (2 * 4096 + 513 B) unkeyed and keyed, and 2 MiB (512-leaf) committed objects and outboards.
/// Act: answer and audit challenges across leaf 0 (0-byte), leaf 2 (final partial), leaf 1 (keyed), and leaf 311 (9-level interior inside 2 MiB).
/// Assert: the 9-level interior packet has merkle_path_bytes.len() == 1_160 and leaf_bytes.len() == 4_096 (total 5_256 B), and every AuditChallenge returns Ok(AuditedChallenge) with exact summary fields.
#[test]
fn answer_and_audit_challenge_round_trip_empty_partial_keyed_and_5256_byte_9_level_packet() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let built_empty = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            b"",
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let partial_obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES + 513, 0x52);
    let built_partial = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &partial_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });
    let built_keyed = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &partial_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let two_mib_obj = deterministic_pattern(512 * CT_MERKLE_LEAF_BYTES, 0x53);
    let built_2mib = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &two_mib_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    let req_empty =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(built_empty.root.into_merkle_root()),
            total_byte_length: Some(0),
            challenged_leaf_index: Some(0),
            expected_leaf_byte_length: Some(0),
            ..Default::default()
        });
    let req_partial =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(built_partial.root.into_merkle_root()),
            total_byte_length: Some(built_partial.total_byte_length),
            challenged_leaf_index: Some(2),
            expected_leaf_byte_length: Some(513),
            ..Default::default()
        });
    let req_keyed =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(built_keyed.root.into_merkle_root()),
            total_byte_length: Some(built_keyed.total_byte_length),
            challenged_leaf_index: Some(1),
            expected_leaf_byte_length: Some(4_096),
            ..Default::default()
        });
    let req_2mib =
        build_merkle_custody_challenge_request_view(MerkleCustodyChallengeRequestViewOverrides {
            target_root: Some(built_2mib.root.into_merkle_root()),
            total_byte_length: Some(built_2mib.total_byte_length),
            challenged_leaf_index: Some(311),
            expected_leaf_byte_length: Some(4_096),
            ..Default::default()
        });

    // Act
    let pkt_empty = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            None,
            &req_empty,
            b"",
            &built_empty.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );
    let pkt_partial = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            None,
            &req_partial,
            &partial_obj,
            &built_partial.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );
    let pkt_keyed = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            Some(&secret),
            &req_keyed,
            &partial_obj,
            &built_keyed.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );
    let pkt_2mib = run_answer_challenge(
        &deps,
        params,
        build_ct_merkle_answer_challenge_payload(
            None,
            &req_2mib,
            &two_mib_obj,
            &built_2mib.outboard_bytes,
            CtMerkleAnswerChallengePayloadOverrides::default(),
        ),
    );

    let audit_empty = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &req_empty,
            &pkt_empty,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );
    let audit_partial = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &req_partial,
            &pkt_partial,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );
    let audit_keyed = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            Some(&secret),
            &req_keyed,
            &pkt_keyed,
            CtMerkleAuditChallengePayloadOverrides {
                compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
            },
        )),
    );
    let audit_2mib = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &req_2mib,
            &pkt_2mib,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
    );

    // Assert
    assert!(pkt_empty.leaf_bytes.is_empty());
    assert_eq!(pkt_empty.merkle_path_bytes, 0_u64.to_le_bytes());
    assert_eq!(pkt_partial.leaf_bytes, &partial_obj[8_192..]);
    assert_eq!(pkt_2mib.merkle_path_bytes.len(), 1_160);
    assert_eq!(pkt_2mib.leaf_bytes.len(), 4_096);
    assert_eq!(
        pkt_2mib.merkle_path_bytes.len() + pkt_2mib.leaf_bytes.len(),
        5_256
    );

    assert_eq!(
        audit_empty,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
            CtMerkleAuditedChallengeSummary {
                target_root: built_empty.root,
                challenge_nonce: req_empty.challenge_nonce,
                total_byte_length: 0,
                challenged_leaf_index: 0,
                verified_leaf_bytes: 0,
                verified_path_bytes: 8,
            }
        ))
    );
    assert_eq!(
        audit_partial,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
            CtMerkleAuditedChallengeSummary {
                target_root: built_partial.root,
                challenge_nonce: req_partial.challenge_nonce,
                total_byte_length: built_partial.total_byte_length,
                challenged_leaf_index: 2,
                verified_leaf_bytes: 513,
                verified_path_bytes: 8 + CT_MERKLE_PARENT_NODE_BYTES,
            }
        ))
    );
    assert_eq!(
        audit_keyed,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
            CtMerkleAuditedChallengeSummary {
                target_root: built_keyed.root,
                challenge_nonce: req_keyed.challenge_nonce,
                total_byte_length: built_keyed.total_byte_length,
                challenged_leaf_index: 1,
                verified_leaf_bytes: 4_096,
                verified_path_bytes: 8 + 2 * CT_MERKLE_PARENT_NODE_BYTES,
            }
        ))
    );
    assert_eq!(
        audit_2mib,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
            CtMerkleAuditedChallengeSummary {
                target_root: built_2mib.root,
                challenge_nonce: req_2mib.challenge_nonce,
                total_byte_length: built_2mib.total_byte_length,
                challenged_leaf_index: 311,
                verified_leaf_bytes: 4_096,
                verified_path_bytes: 1_160,
            }
        ))
    );
} // answer_and_audit_challenge_round_trip_empty_partial_keyed_and_5256_byte_9_level_packet
