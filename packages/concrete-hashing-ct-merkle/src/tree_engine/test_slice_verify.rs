//! Unit tests proving `VerifySlice` scheme/metadata refusals, range/geometry/boundary-witness/proof-width
//! refusals, and tampered slice/witness/proof/coordinate/key authentication refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides,
    MerkleRootConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    PlaintextRootDisclosureMode, build_ct_merkle_512_root, build_merkle_root,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CT_MERKLE_PARENT_NODE_BYTES, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleDeclarationError,
    CtMerkleTreeCompressionMode,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::ExecuteCtMerkleTreeEnginePayload;
use super::mock::{
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleExtractSlicePayloadOverrides,
    CtMerkleVerifySlicePayloadOverrides, ExecuteCtMerkleTreeEngineDepsOverrides,
    ExecuteCtMerkleTreeEngineParamsOverrides, build_ct_merkle_build_outboard_payload,
    build_ct_merkle_extract_slice_payload, build_ct_merkle_verify_slice_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;
use super::test_outboard::run_build_outboard;
use super::test_slice::run_extract_slice;

/// Covers: CR-02@v2, EC-02, BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED
/// Contract: VerifySlice refuses non-CtMerkle512_4kV1 scheme_id or Blake3Bao1k root with Declaration(CommitmentSchemeMismatch) and refuses slice_view.total_byte_length or u64le proof header mismatch with SliceMetadataMismatch.
/// Arrange: slice views constructed via build_merkle_verified_slice_view targeting Blake3Bao1k scheme_id, Blake3Bao1k root, total_byte_length disagreement, and mismatched u64le proof header prefix.
/// Act: dispatch each invalid VerifySlice payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn verify_slice_refuses_scheme_root_narrowing_and_metadata_mismatches() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let base_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides::default());
    let wrong_scheme_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let blake3_root_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            bytes: None,
        })),
        ..Default::default()
    });
    let mut bad_header_proof = vec![0_u8; 8 + 2 * CT_MERKLE_PARENT_NODE_BYTES];
    bad_header_proof[..8].copy_from_slice(&77_777_u64.to_le_bytes());
    let wrong_proof_header_view =
        build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
            proof_bytes: Some(bad_header_proof),
            ..Default::default()
        });

    let cases = [
        (
            "BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED: wrong_scheme_id",
            build_ct_merkle_verify_slice_payload(
                None,
                &wrong_scheme_view,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::Declaration(
                CtMerkleDeclarationError::CommitmentSchemeMismatch {
                    expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                    actual: CommitmentSchemeId::Blake3Bao1k,
                },
            )),
        ),
        (
            "BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED: blake3_root_narrowing",
            build_ct_merkle_verify_slice_payload(
                None,
                &blake3_root_view,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::Declaration(
                CtMerkleDeclarationError::CommitmentSchemeMismatch {
                    expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                    actual: CommitmentSchemeId::Blake3Bao1k,
                },
            )),
        ),
        (
            "BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED: total_byte_length_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_total_bytes: Some(base_view.total_byte_length + 1),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: base_view.total_byte_length + 1,
                candidate_total_bytes: base_view.total_byte_length,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-SCHEME-OR-METADATA-REFUSED: proof_header_prefix_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &wrong_proof_header_view,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: wrong_proof_header_view.total_byte_length,
                candidate_total_bytes: 77_777,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::VerifySlice(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // verify_slice_refuses_scheme_root_narrowing_and_metadata_mismatches

/// Covers: CR-02@v2, EC-02, BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED
/// Contract: VerifySlice refuses slice length exceeding bound, u64 range overflow, candidate slice length mismatch, empty slice on non-empty object, out-of-bounds range, leaf-geometry mismatch, boundary-witness length mismatch, and proof byte length mismatch.
/// Arrange: valid unaligned slice view mutated across all 8 structural/geometry/witness refusal cases.
/// Act: dispatch each invalid VerifySlice payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn verify_slice_refuses_range_length_leaf_geometry_witness_and_proof_width_violations() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let total_byte_length: u64 = 8_192;
    let base_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(total_byte_length),
        slice_start: Some(100),
        slice_bytes: Some(vec![0xAB; 500]),
        ..Default::default()
    });
    let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).expect("fits u32");
    let bad_leaf_geom = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(total_byte_length),
        slice_start: Some(100),
        slice_bytes: Some(vec![0xAB; 500]),
        spanned_leaf_count: Some(2),
        ..Default::default()
    });
    let bad_witness_len = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(total_byte_length),
        slice_start: Some(100),
        slice_bytes: Some(vec![0xAB; 500]),
        leading_leaf_prefix_bytes: Some(vec![0_u8; 99]),
        ..Default::default()
    });
    let bad_proof_len = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(total_byte_length),
        slice_start: Some(100),
        slice_bytes: Some(vec![0xAB; 500]),
        proof_bytes: Some(vec![0_u8; base_view.proof_bytes.len() - 1]),
        ..Default::default()
    });
    let empty_slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        total_byte_length: Some(total_byte_length),
        slice_start: Some(100),
        slice_bytes: Some(Vec::new()),
        ..Default::default()
    });

    let cases = [
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: slice_length_exceeds_bound",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_byte_length: Some(max_slice_u32 + 1),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceLengthExceedsBound {
                max_slice_bytes: max_slice_u32,
                actual_slice_bytes: CT_MERKLE_MAX_VERIFIED_SLICE_BYTES + 1,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: slice_range_overflow",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_start: Some(u64::MAX - 10),
                    expected_slice_byte_length: Some(500),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceRangeOverflow {
                slice_start: u64::MAX - 10,
                slice_byte_length: 500,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: candidate_slice_length_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_byte_length: Some(501),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::CandidateSliceLengthMismatch {
                expected_slice_bytes: 501,
                actual_slice_bytes: 500,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: empty_slice_on_non_empty_object",
            build_ct_merkle_verify_slice_payload(
                None,
                &empty_slice_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length,
                slice_start: 100,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: slice_out_of_object_bounds",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_start: Some(total_byte_length - 100),
                    expected_slice_byte_length: Some(500),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length,
                slice_start: total_byte_length - 100,
                slice_byte_length: 500,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: leaf_geometry_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &bad_leaf_geom,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::SliceLeafGeometryMismatch {
                expected_first_leaf_index: 0,
                actual_first_leaf_index: 0,
                expected_spanned_leaves: 1,
                actual_spanned_leaves: 2,
                expected_final_leaf_bytes: 4_096,
                actual_final_leaf_bytes: 4_096,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: boundary_witness_length_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &bad_witness_len,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes: 100,
                actual_leading_prefix_bytes: 99,
                expected_trailing_suffix_bytes: 3_496,
                actual_trailing_suffix_bytes: 3_496,
            }),
        ),
        (
            "BRANCH-VERIFY-SLICE-RANGE-LENGTH-GEOMETRY-OR-WITNESS-REFUSED: proof_byte_length_mismatch",
            build_ct_merkle_verify_slice_payload(
                None,
                &bad_proof_len,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
            Err(CtMerkleError::SliceProofByteLengthMismatch {
                total_byte_length,
                slice_start: 100,
                slice_byte_length: 500,
                expected_proof_bytes: base_view.proof_bytes.len(),
                actual_proof_bytes: bad_proof_len.proof_bytes.len(),
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::VerifySlice(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // verify_slice_refuses_range_length_leaf_geometry_witness_and_proof_width_violations

/// Covers: CR-02@v2, EC-02, SW-04, BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED
/// Contract: VerifySlice refuses wrong expected_root, wrong expected_slice_start, tampered slice_bytes, tampered leading/trailing boundary witnesses, tampered proof parent nodes, and wrong keyed verification secret with SliceAuthenticationFailed.
/// Arrange: valid unaligned unkeyed slice view and keyed slice view with targeted single-byte tamper and credential/coordinate mismatches.
/// Act: dispatch each tampered VerifySlice payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns Err(CtMerkleError::SliceAuthenticationFailed) with exact coordinates.
#[test]
fn verify_slice_refuses_tampered_slice_witness_proof_coordinate_and_wrong_key() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES, 0x48);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let extracted = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                slice_start: Some(100),
                slice_byte_length: Some(500),
                ..Default::default()
            },
        ),
    );
    let base_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(extracted.root.into_merkle_root()),
        total_byte_length: Some(extracted.total_byte_length),
        slice_start: Some(extracted.slice_start),
        proof_bytes: Some(extracted.proof_bytes.clone()),
        slice_bytes: Some(extracted.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });
    let wrong_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xBB; 64]),
    });

    let mut bad_slice_bytes = extracted.slice_bytes.clone();
    bad_slice_bytes[0] ^= 0x01;
    let tampered_slice = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(extracted.root.into_merkle_root()),
        total_byte_length: Some(extracted.total_byte_length),
        slice_start: Some(extracted.slice_start),
        proof_bytes: Some(extracted.proof_bytes.clone()),
        slice_bytes: Some(bad_slice_bytes),
        leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });

    let mut bad_prefix_bytes = extracted.leading_leaf_prefix_bytes.clone();
    bad_prefix_bytes[0] ^= 0x01;
    let tampered_prefix = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(extracted.root.into_merkle_root()),
        total_byte_length: Some(extracted.total_byte_length),
        slice_start: Some(extracted.slice_start),
        proof_bytes: Some(extracted.proof_bytes.clone()),
        slice_bytes: Some(extracted.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(bad_prefix_bytes),
        trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });

    let mut bad_suffix_bytes = extracted.trailing_leaf_suffix_bytes.clone();
    bad_suffix_bytes[0] ^= 0x01;
    let tampered_suffix = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(extracted.root.into_merkle_root()),
        total_byte_length: Some(extracted.total_byte_length),
        slice_start: Some(extracted.slice_start),
        proof_bytes: Some(extracted.proof_bytes.clone()),
        slice_bytes: Some(extracted.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(bad_suffix_bytes),
        ..Default::default()
    });

    let mut bad_proof_bytes = extracted.proof_bytes.clone();
    bad_proof_bytes[8] ^= 0x01;
    let tampered_proof = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(extracted.root.into_merkle_root()),
        total_byte_length: Some(extracted.total_byte_length),
        slice_start: Some(extracted.slice_start),
        proof_bytes: Some(bad_proof_bytes),
        slice_bytes: Some(extracted.slice_bytes),
        leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes),
        trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes),
        ..Default::default()
    });

    let verification_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
    };
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        ..Default::default()
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(verification_secret_form),
        secret_bytes: Some(vec![0x28; CT_MERKLE_VERIFICATION_SECRET_BYTES]),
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
    let extracted_keyed = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            Some(&secret_a),
            &obj,
            &built_keyed.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_keyed.root),
                slice_start: Some(100),
                slice_byte_length: Some(500),
                ..Default::default()
            },
        ),
    );
    let keyed_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Keyed)),
        root: Some(extracted_keyed.root.into_merkle_root()),
        total_byte_length: Some(extracted_keyed.total_byte_length),
        slice_start: Some(extracted_keyed.slice_start),
        proof_bytes: Some(extracted_keyed.proof_bytes),
        slice_bytes: Some(extracted_keyed.slice_bytes),
        leading_leaf_prefix_bytes: Some(extracted_keyed.leading_leaf_prefix_bytes),
        trailing_leaf_suffix_bytes: Some(extracted_keyed.trailing_leaf_suffix_bytes),
        ..Default::default()
    });

    let expected_err = Err(CtMerkleError::SliceAuthenticationFailed {
        total_byte_length: built.total_byte_length,
        slice_start: 100,
        slice_byte_length: 500,
    });
    let cases = [
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: wrong_expected_root",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_root: Some(wrong_root),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: wrong_expected_slice_start",
            build_ct_merkle_verify_slice_payload(
                None,
                &base_view,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_slice_start: Some(200),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: tampered_slice_bytes",
            build_ct_merkle_verify_slice_payload(
                None,
                &tampered_slice,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: tampered_leading_prefix",
            build_ct_merkle_verify_slice_payload(
                None,
                &tampered_prefix,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: tampered_trailing_suffix",
            build_ct_merkle_verify_slice_payload(
                None,
                &tampered_suffix,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: tampered_proof_node",
            build_ct_merkle_verify_slice_payload(
                None,
                &tampered_proof,
                CtMerkleVerifySlicePayloadOverrides::default(),
            ),
        ),
        (
            "BRANCH-VERIFY-SLICE-AUTHENTICATION-FAILED: wrong_keyed_secret",
            build_ct_merkle_verify_slice_payload(
                Some(&secret_b),
                &keyed_view,
                CtMerkleVerifySlicePayloadOverrides {
                    compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                    ..Default::default()
                },
            ),
        ),
    ];

    for (case_name, payload) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::VerifySlice(payload),
        );

        // Assert
        assert_eq!(outcome, expected_err, "{case_name}");
    }
} // verify_slice_refuses_tampered_slice_witness_proof_coordinate_and_wrong_key
