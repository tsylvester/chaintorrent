//! Unit tests proving closed `CT-MERKLE-512-4K-V1` engine operation and target identifiers, secret-free `Debug`
//! diagnostics, Option C1 `Absent` tree-proof refusal, verification-secret pairing admission, and standalone
//! function mock behavior for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeAuditPacketViewOverrides, MerkleCustodyChallengeRequestViewOverrides,
    MerkleVerifiedSliceViewOverrides, build_merkle_custody_challenge_audit_packet_view,
    build_merkle_custody_challenge_request_view, build_merkle_verified_slice_view,
};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleDeclarationError,
    CtMerkleTreeCompressionMode,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleDigestOutputTarget, CtMerkleTreeEngineOperation, CtMerkleXofOutputTarget,
    ExecuteCtMerkleTreeEngineFn, ExecuteCtMerkleTreeEnginePayload,
};
use super::mock::{
    CtMerkleAnswerChallengePayloadOverrides, CtMerkleAuditChallengePayloadOverrides,
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleDigestBytes64PayloadOverrides,
    CtMerkleExpandXofPayloadOverrides, CtMerkleExtractSlicePayloadOverrides,
    CtMerkleVerifyOutboardPayloadOverrides, CtMerkleVerifySlicePayloadOverrides,
    ExecuteCtMerkleTreeEngineDepsOverrides, ExecuteCtMerkleTreeEngineParamsOverrides,
    build_ct_merkle_answer_challenge_payload, build_ct_merkle_audit_challenge_payload,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_digest_bytes64_payload,
    build_ct_merkle_expand_xof_payload, build_ct_merkle_extract_slice_payload,
    build_ct_merkle_verify_outboard_payload, build_ct_merkle_verify_slice_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::mock_outputs::mock_execute_ct_merkle_tree_engine;

pub(super) fn deterministic_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let low = u8::try_from(idx & 0xFF).unwrap_or(0);
            let mid = u8::try_from((idx >> 8) & 0xFF).unwrap_or(0);
            low.wrapping_mul(31).wrapping_add(mid).wrapping_add(seed)
        })
        .collect()
}

/// Covers: CR-02@v2, CR-11, EC-02, SW-04, BRANCH-CLOSED-SET-SPELLING-AND-ORDER
/// Contract: CtMerkleTreeEngineOperation exposes all 8 canonical snake-case names in strictly ascending ALL and BTreeSet order, ExecuteCtMerkleTreeEnginePayload::operation maps every arm to its owning variant, and CtMerkleDigestOutputTarget and CtMerkleXofOutputTarget order deterministically.
/// Arrange: ALL operation variants, reversed operation/target lists, and built payloads covering all 8 ExecuteCtMerkleTreeEnginePayload arms alongside mock_execute_ct_merkle_tree_engine typed as ExecuteCtMerkleTreeEngineFn.
/// Act: project operation names, query payload.operation(), sort into BTreeSets, and invoke mock_execute_ct_merkle_tree_engine across all 8 arms.
/// Assert: names match independent canonical snake-case literals, ALL ascends strictly under PartialOrd/Ord and matches BTreeSet iteration, every payload maps to its matching operation, target BTreeSets order deterministically, and the function mock returns Ok for every arm.
#[test]
fn closed_operation_and_target_identifiers_expose_canonical_spellings_and_strict_order() {
    // Arrange
    let all_ops = CtMerkleTreeEngineOperation::ALL;
    let reversed_ops = [
        CtMerkleTreeEngineOperation::ExpandXof,
        CtMerkleTreeEngineOperation::DigestBytes64,
        CtMerkleTreeEngineOperation::AuditChallenge,
        CtMerkleTreeEngineOperation::AnswerChallenge,
        CtMerkleTreeEngineOperation::VerifySlice,
        CtMerkleTreeEngineOperation::ExtractSlice,
        CtMerkleTreeEngineOperation::VerifyOutboard,
        CtMerkleTreeEngineOperation::BuildOutboard,
    ];
    let digest_targets = [
        CtMerkleDigestOutputTarget::SecretWrapped {
            output_secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
            },
        },
        CtMerkleDigestOutputTarget::SecretWrapped {
            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
            },
        },
        CtMerkleDigestOutputTarget::PublicFixed,
    ];
    let xof_targets = [
        CtMerkleXofOutputTarget::SecretWrapped {
            output_secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 96,
            },
        },
        CtMerkleXofOutputTarget::SecretWrapped {
            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 96,
            },
        },
        CtMerkleXofOutputTarget::PublicStream {
            output_byte_length: 128,
        },
        CtMerkleXofOutputTarget::PublicStream {
            output_byte_length: 32,
        },
    ];
    let object_bytes = b"sample";
    let outboard_bytes = [6_u64.to_le_bytes().as_slice()].concat();
    let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides::default());
    let request = build_merkle_custody_challenge_request_view(
        MerkleCustodyChallengeRequestViewOverrides::default(),
    );
    let audit_packet = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides::default(),
    );
    let payloads = [
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            object_bytes,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(build_ct_merkle_verify_outboard_payload(
            None,
            object_bytes,
            &outboard_bytes,
            CtMerkleVerifyOutboardPayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            object_bytes,
            &outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &slice_view,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(
            build_ct_merkle_answer_challenge_payload(
                None,
                &request,
                object_bytes,
                &outboard_bytes,
                CtMerkleAnswerChallengePayloadOverrides::default(),
            ),
        ),
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(build_ct_merkle_audit_challenge_payload(
            None,
            &request,
            &audit_packet,
            CtMerkleAuditChallengePayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"",
            object_bytes,
            CtMerkleDigestBytes64PayloadOverrides::default(),
        )),
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"",
            object_bytes,
            CtMerkleExpandXofPayloadOverrides::default(),
        )),
    ];
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let mock_fn: ExecuteCtMerkleTreeEngineFn = mock_execute_ct_merkle_tree_engine;
    let real_fn: ExecuteCtMerkleTreeEngineFn = execute_ct_merkle_tree_engine;
    let _ = real_fn;

    // Act
    let spellings = all_ops.map(CtMerkleTreeEngineOperation::name);
    let ordered_ops: Vec<CtMerkleTreeEngineOperation> = reversed_ops
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mapped_ops = payloads.map(|p| p.operation());
    let ordered_digest_targets: Vec<CtMerkleDigestOutputTarget> = digest_targets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_xof_targets: Vec<CtMerkleXofOutputTarget> = xof_targets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mock_outcomes: Vec<bool> = payloads
        .into_iter()
        .map(|p| mock_fn(&deps, params, p).is_ok())
        .collect();

    // Assert
    assert_eq!(
        spellings,
        [
            "build_outboard",
            "verify_outboard",
            "extract_slice",
            "verify_slice",
            "answer_challenge",
            "audit_challenge",
            "digest_bytes64",
            "expand_xof",
        ]
    );
    for pair in all_ops.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(ordered_ops, all_ops);
    assert_eq!(mapped_ops, all_ops);
    assert_eq!(
        ordered_digest_targets,
        vec![digest_targets[2], digest_targets[1], digest_targets[0]]
    );
    for pair in ordered_digest_targets.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
    }
    assert_eq!(
        ordered_xof_targets,
        vec![
            xof_targets[3],
            xof_targets[2],
            xof_targets[1],
            xof_targets[0],
        ]
    );
    for pair in ordered_xof_targets.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
    }
    assert_eq!(mock_outcomes, vec![true; 8]);
} // closed_operation_and_target_identifiers_expose_canonical_spellings_and_strict_order

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN
/// Contract: every Merkle tree, outboard, verified-slice, and custody-challenge operation refuses CtMerkleTreeCompressionMode::AbsentSentinel with CtMerkleError::AbsentDisclosureForbidsTreeProof.
/// Arrange: all 6 Merkle payloads constructed with compression_mode AbsentSentinel.
/// Act: dispatch each payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns Err(CtMerkleError::AbsentDisclosureForbidsTreeProof).
#[test]
fn all_merkle_operations_refuse_absent_sentinel_compression_mode() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let object_bytes = b"absent-disclosure-object";
    let outboard_bytes = [u64::try_from(object_bytes.len())
        .expect("len fits u64")
        .to_le_bytes()
        .as_slice()]
    .concat();
    let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides::default());
    let request = build_merkle_custody_challenge_request_view(
        MerkleCustodyChallengeRequestViewOverrides::default(),
    );
    let audit_packet = build_merkle_custody_challenge_audit_packet_view(
        MerkleCustodyChallengeAuditPacketViewOverrides::default(),
    );
    let payloads = [
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: build_outboard",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    None,
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                        ..Default::default()
                    },
                ),
            ),
        ),
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: verify_outboard",
            ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(
                build_ct_merkle_verify_outboard_payload(
                    None,
                    object_bytes,
                    &outboard_bytes,
                    CtMerkleVerifyOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                        ..Default::default()
                    },
                ),
            ),
        ),
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: extract_slice",
            ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
                None,
                object_bytes,
                &outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                    ..Default::default()
                },
            )),
        ),
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: verify_slice",
            ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
                None,
                &slice_view,
                CtMerkleVerifySlicePayloadOverrides {
                    compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                    ..Default::default()
                },
            )),
        ),
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: answer_challenge",
            ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(
                build_ct_merkle_answer_challenge_payload(
                    None,
                    &request,
                    object_bytes,
                    &outboard_bytes,
                    CtMerkleAnswerChallengePayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                    },
                ),
            ),
        ),
        (
            "BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN: audit_challenge",
            ExecuteCtMerkleTreeEnginePayload::AuditChallenge(
                build_ct_merkle_audit_challenge_payload(
                    None,
                    &request,
                    &audit_packet,
                    CtMerkleAuditChallengePayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::AbsentSentinel),
                    },
                ),
            ),
        ),
    ];

    for (case_name, payload) in payloads {
        // Act
        let outcome = execute_ct_merkle_tree_engine(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleError::AbsentDisclosureForbidsTreeProof),
            "{case_name} must refuse AbsentSentinel"
        );
    }
} // all_merkle_operations_refuse_absent_sentinel_compression_mode

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-TREE-COMPRESSION-SECRET-MISMATCH
/// Contract: Merkle operations refuse UnkeyedCshake256_512 with Some(secret), KeyedKmac256_512 with None, wrong SecretMaterialKind/SecretCustodyClass with InvalidVerificationSecretForm, and wrong VerificationSecret byte length with VerificationSecretLengthMismatch.
/// Arrange: valid 32-byte VerificationSecret, CustodyProtected IdentitySigningKey (32B), MemoryOnly DerivedKeyMaterial (32B), and short 16-byte VerificationSecret across BuildOutboard payloads.
/// Act: dispatch each mismatched compression-mode/secret pairing through execute_ct_merkle_tree_engine.
/// Assert: each call returns the exact expected CtMerkleError variant and fields.
#[test]
fn merkle_operations_refuse_every_verification_secret_pairing_form_and_length_mismatch() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let object_bytes = b"key-admission-check";
    let expected_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
    };
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_form),
        ..Default::default()
    });
    let custody_protected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });
    let wrong_memory_only_kind = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        ..Default::default()
    });
    let short_verification_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        }),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-TREE-COMPRESSION-SECRET-MISMATCH: unkeyed_with_secret",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    Some(&valid_secret),
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::UnkeyedCshake256_512),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::UnexpectedVerificationSecret {
                compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
            }),
        ),
        (
            "BRANCH-TREE-COMPRESSION-SECRET-MISMATCH: keyed_missing_secret",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    None,
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::MissingKeyedVerificationSecret),
        ),
        (
            "BRANCH-TREE-COMPRESSION-SECRET-MISMATCH: keyed_wrong_custody_class",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    Some(&custody_protected_secret),
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::Declaration(
                CtMerkleDeclarationError::InvalidVerificationSecretForm {
                    expected: expected_form,
                    actual: custody_protected_secret.form_descriptor(),
                },
            )),
        ),
        (
            "BRANCH-TREE-COMPRESSION-SECRET-MISMATCH: keyed_wrong_memory_only_kind",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    Some(&wrong_memory_only_kind),
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::Declaration(
                CtMerkleDeclarationError::InvalidVerificationSecretForm {
                    expected: expected_form,
                    actual: wrong_memory_only_kind.form_descriptor(),
                },
            )),
        ),
        (
            "BRANCH-TREE-COMPRESSION-SECRET-MISMATCH: keyed_wrong_secret_length",
            ExecuteCtMerkleTreeEnginePayload::BuildOutboard(
                build_ct_merkle_build_outboard_payload(
                    Some(&short_verification_secret),
                    object_bytes,
                    CtMerkleBuildOutboardPayloadOverrides {
                        compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::VerificationSecretLengthMismatch {
                expected_bytes: CT_MERKLE_VERIFICATION_SECRET_BYTES,
                actual_bytes: 16,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(&deps, params, payload);

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // merkle_operations_refuse_every_verification_secret_pairing_form_and_length_mismatch
