//! Unit tests proving `ExtractSlice` refusals and `ExtractSlice`/`VerifySlice` round-trips across `0`-byte root
//! leaves, single-leaf slices, leaf/EOF-aligned multi-leaf slices (including `1_416`-byte `16 KiB` piece proofs
//! inside `4 MiB` objects), non-leaf-aligned slices with boundary witnesses, and keyed modes for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CT_MERKLE_PARENT_NODE_BYTES,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleExtractSlicePayload, CtMerkleExtractedSlice, ExecuteCtMerkleTreeEngineDeps,
    ExecuteCtMerkleTreeEngineParams, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleExtractSlicePayloadOverrides,
    ExecuteCtMerkleTreeEngineDepsOverrides, ExecuteCtMerkleTreeEngineParamsOverrides,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_extract_slice_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};
use super::test::deterministic_pattern;
use super::test_outboard::run_build_outboard;

pub(super) fn run_extract_slice(
    deps: &ExecuteCtMerkleTreeEngineDeps,
    params: ExecuteCtMerkleTreeEngineParams,
    payload: CtMerkleExtractSlicePayload<'_>,
) -> CtMerkleExtractedSlice {
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(extracted) =
        execute_ct_merkle_tree_engine(
            deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::ExtractSlice(payload),
        )
        .expect("extract slice succeeds")
    else {
        panic!("expected ExtractedSlice variant");
    };
    extracted
}

/// Covers: CR-02@v2, EC-02, BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED
/// Contract: ExtractSlice refuses oversized outboards, oversized total_byte_length, object length mismatch, outboard byte length mismatch, and u64le outboard header mismatch with SliceMetadataMismatch.
/// Arrange: valid 2-leaf built outboard with mutations for each outboard/metadata refusal condition.
/// Act: dispatch each invalid ExtractSlice payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn extract_slice_refuses_outboard_capacity_length_and_header_metadata_mismatches() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES, 0x31);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let oversized_outboard = vec![0_u8; CT_MERKLE_MAX_OUTBOARD_BYTES + 1];
    let oversized_total_bytes = 16_377_u64 * u64::try_from(CT_MERKLE_LEAF_BYTES).expect("fits");
    let expected_oversized_outboard = 16_376_usize * CT_MERKLE_PARENT_NODE_BYTES + 8;
    let mut bad_header = built.outboard_bytes.clone();
    bad_header[..8].copy_from_slice(&12_345_u64.to_le_bytes());

    let cases = [
        (
            "BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED: outboard_exceeds_capacity",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &oversized_outboard,
                CtMerkleExtractSlicePayloadOverrides {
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
            "BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED: total_byte_length_exceeds_capacity",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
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
            "BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED: object_length_mismatch",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj[..32],
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    total_byte_length: Some(built.total_byte_length),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: built.total_byte_length,
                actual_object_bytes: 32,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED: outboard_byte_length_mismatch",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes[..16],
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::OutboardByteLengthMismatch {
                total_byte_length: built.total_byte_length,
                expected_outboard_bytes: built.outboard_bytes.len(),
                actual_outboard_bytes: 16,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-OUTBOARD-OR-METADATA-REFUSED: header_metadata_mismatch",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &bad_header,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceMetadataMismatch {
                expected_total_bytes: built.total_byte_length,
                candidate_total_bytes: 12_345,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::ExtractSlice(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // extract_slice_refuses_outboard_capacity_length_and_header_metadata_mismatches

/// Covers: CR-02@v2, EC-02, BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED
/// Contract: ExtractSlice refuses slice_byte_length exceeding CT_MERKLE_MAX_VERIFIED_SLICE_BYTES, u64 range overflow, zero-length slice on non-empty object, and out-of-bounds ranges on empty and non-empty objects.
/// Arrange: valid 2-leaf and 0-byte built outboards paired with oversized, overflowing, empty-on-non-empty, non-zero-start-on-empty, and past-EOF slice ranges.
/// Act: dispatch each invalid ExtractSlice payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected CtMerkleError variant and fields.
#[test]
fn extract_slice_refuses_slice_bound_overflow_empty_and_out_of_bounds_ranges() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES, 0x32);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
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
    let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).expect("fits u32");

    let cases = [
        (
            "BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED: slice_exceeds_max_bound",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    slice_start: Some(0),
                    slice_byte_length: Some(max_slice_u32 + 1),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceLengthExceedsBound {
                max_slice_bytes: max_slice_u32,
                actual_slice_bytes: CT_MERKLE_MAX_VERIFIED_SLICE_BYTES + 1,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED: slice_range_overflow",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    slice_start: Some(u64::MAX - 4),
                    slice_byte_length: Some(16),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceRangeOverflow {
                slice_start: u64::MAX - 4,
                slice_byte_length: 16,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED: empty_slice_on_non_empty_object",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    slice_start: Some(10),
                    slice_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length: built.total_byte_length,
                slice_start: 10,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED: non_zero_start_on_empty_object",
            build_ct_merkle_extract_slice_payload(
                None,
                b"",
                &built_empty.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built_empty.root),
                    slice_start: Some(1),
                    slice_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length: 0,
                slice_start: 1,
                slice_byte_length: 0,
            }),
        ),
        (
            "BRANCH-EXTRACT-SLICE-RANGE-OR-BOUND-REFUSED: slice_past_eof",
            build_ct_merkle_extract_slice_payload(
                None,
                &obj,
                &built.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built.root),
                    slice_start: Some(built.total_byte_length - 10),
                    slice_byte_length: Some(11),
                    ..Default::default()
                },
            ),
            Err(CtMerkleError::SliceOutOfObjectBounds {
                total_byte_length: built.total_byte_length,
                slice_start: built.total_byte_length - 10,
                slice_byte_length: 11,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(
            &deps,
            params,
            ExecuteCtMerkleTreeEnginePayload::ExtractSlice(payload),
        );

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // extract_slice_refuses_slice_bound_overflow_empty_and_out_of_bounds_ranges

/// Covers: CR-02@v2, EC-02, BRANCH-EXTRACT-SLICE-OUTBOARD-AUTHENTICATION-REFUSED
/// Contract: ExtractSlice refuses an outboard whose root disagrees with expected_root with OutboardRootMismatch and refuses a corrupted visited parent node or covered leaf with OutboardParentChainingMismatch.
/// Arrange: valid 4-leaf built outboard with wrong expected_root, tampered parent node index 1, and tampered leaf 0 bytes.
/// Act: dispatch ExtractSlice covering leaf 0 for each tampered case.
/// Assert: wrong expected_root returns OutboardRootMismatch, and tampered visited parent 1 and leaf 0 return OutboardParentChainingMismatch with parent_node_index 1 and total_parent_nodes 3.
#[test]
fn extract_slice_refuses_unauthenticated_root_parent_or_covered_leaf() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let obj = deterministic_pattern(4 * CT_MERKLE_LEAF_BYTES, 0x33);
    let built = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );
    let wrong_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xDD; 64]),
    });
    let mut tampered_parent_1 = built.outboard_bytes.clone();
    tampered_parent_1[8 + CT_MERKLE_PARENT_NODE_BYTES] ^= 0x04;
    let mut tampered_leaf_0 = obj.clone();
    tampered_leaf_0[77] ^= 0x02;

    // Act
    let root_mismatch = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(wrong_root),
                slice_start: Some(0),
                slice_byte_length: Some(4_096),
                ..Default::default()
            },
        )),
    );
    let parent_mismatch = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &tampered_parent_1,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                slice_start: Some(0),
                slice_byte_length: Some(4_096),
                ..Default::default()
            },
        )),
    );
    let leaf_mismatch = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &tampered_leaf_0,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                slice_start: Some(0),
                slice_byte_length: Some(4_096),
                ..Default::default()
            },
        )),
    );

    // Assert
    assert_eq!(
        root_mismatch,
        Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: built.total_byte_length,
        })
    );
    assert_eq!(
        parent_mismatch,
        Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: 1,
            total_parent_nodes: 3,
        })
    );
    assert_eq!(
        leaf_mismatch,
        Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: 1,
            total_parent_nodes: 3,
        })
    );
} // extract_slice_refuses_unauthenticated_root_parent_or_covered_leaf
