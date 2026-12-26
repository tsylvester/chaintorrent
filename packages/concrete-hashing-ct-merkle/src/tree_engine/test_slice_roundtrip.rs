//! Unit tests proving `ExtractSlice` and `VerifySlice` round-trips across `0`-byte root leaves, single-leaf
//! slices, leaf/EOF-aligned multi-leaf slices (including `1_416`-byte `16 KiB` piece proofs inside `4 MiB`
//! objects), non-leaf-aligned slices with boundary witnesses, and keyed modes for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::merkle_commitment::{
    MerkleVerifiedSliceViewOverrides, PlaintextRootDisclosureMode, build_merkle_verified_slice_view,
};

use crate::declaration::{
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleTreeCompressionMode,
};

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleVerifiedSliceSummary, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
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

/// Covers: CR-02@v2, SW-04, BRANCH-EXTRACT-SLICE-SUCCESS, BRANCH-VERIFY-SLICE-SUCCESS
/// Contract: ExtractSlice and VerifySlice round-trip 0-byte root leaves, single-leaf slices, non-leaf-aligned slices with leading/trailing boundary witnesses across single and multiple leaves, keyed slices, and a 1_416-byte 16 KiB piece proof inside a 4 MiB object.
/// Arrange: 0-byte, 3-leaf partial (2 * 4096 + 700 B), 3-leaf keyed, and 4 MiB (1_024-leaf) committed objects and outboards.
/// Act: extract slices at 0-byte, unaligned interior (offset 100, len 500), unaligned multi-leaf spanning EOF-adjacent tail (offset 300, len 8_200), unaligned keyed slice, and aligned 16 KiB piece inside 4 MiB, then verify each via VerifySlice.
/// Assert: proof_bytes length equals 1_416 on the 4 MiB 16 KiB piece, boundary witness lengths and bytes match exact object slices, and every VerifySlice returns Ok(VerifiedSlice) with exact summary coordinates.
#[test]
fn extract_and_verify_slice_round_trip_aligned_unaligned_keyed_and_4mib_16kib_piece() {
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
    let partial_obj = deterministic_pattern(2 * CT_MERKLE_LEAF_BYTES + 700, 0x41);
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
    let four_mib_obj = deterministic_pattern(1_024 * CT_MERKLE_LEAF_BYTES, 0x62);
    let built_4mib = run_build_outboard(
        &deps,
        params,
        build_ct_merkle_build_outboard_payload(
            None,
            &four_mib_obj,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        ),
    );

    // Act
    let ext_empty = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            None,
            b"",
            &built_empty.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_empty.root),
                slice_start: Some(0),
                slice_byte_length: Some(0),
                ..Default::default()
            },
        ),
    );
    let ext_inner_single = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            None,
            &partial_obj,
            &built_partial.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_partial.root),
                slice_start: Some(100),
                slice_byte_length: Some(500),
                ..Default::default()
            },
        ),
    );
    let ext_unaligned_multi = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            None,
            &partial_obj,
            &built_partial.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_partial.root),
                slice_start: Some(300),
                slice_byte_length: Some(8_200),
                ..Default::default()
            },
        ),
    );
    let ext_keyed = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            Some(&secret),
            &partial_obj,
            &built_keyed.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_keyed.root),
                slice_start: Some(4_000),
                slice_byte_length: Some(4_500),
                ..Default::default()
            },
        ),
    );
    let piece_start: u64 = 16_384 * 5;
    let ext_4mib_piece = run_extract_slice(
        &deps,
        params,
        build_ct_merkle_extract_slice_payload(
            None,
            &four_mib_obj,
            &built_4mib.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_4mib.root),
                slice_start: Some(piece_start),
                slice_byte_length: Some(16_384),
                ..Default::default()
            },
        ),
    );

    let view_empty = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(ext_empty.root.into_merkle_root()),
        total_byte_length: Some(ext_empty.total_byte_length),
        slice_start: Some(ext_empty.slice_start),
        first_leaf_index: Some(ext_empty.first_leaf_index),
        spanned_leaf_count: Some(ext_empty.spanned_leaf_count),
        final_leaf_byte_length: Some(ext_empty.final_leaf_byte_length),
        proof_bytes: Some(ext_empty.proof_bytes.clone()),
        slice_bytes: Some(ext_empty.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(ext_empty.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(ext_empty.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });
    let view_inner = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(ext_inner_single.root.into_merkle_root()),
        total_byte_length: Some(ext_inner_single.total_byte_length),
        slice_start: Some(ext_inner_single.slice_start),
        first_leaf_index: Some(ext_inner_single.first_leaf_index),
        spanned_leaf_count: Some(ext_inner_single.spanned_leaf_count),
        final_leaf_byte_length: Some(ext_inner_single.final_leaf_byte_length),
        proof_bytes: Some(ext_inner_single.proof_bytes.clone()),
        slice_bytes: Some(ext_inner_single.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(ext_inner_single.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(ext_inner_single.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });
    let view_multi = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(ext_unaligned_multi.root.into_merkle_root()),
        total_byte_length: Some(ext_unaligned_multi.total_byte_length),
        slice_start: Some(ext_unaligned_multi.slice_start),
        first_leaf_index: Some(ext_unaligned_multi.first_leaf_index),
        spanned_leaf_count: Some(ext_unaligned_multi.spanned_leaf_count),
        final_leaf_byte_length: Some(ext_unaligned_multi.final_leaf_byte_length),
        proof_bytes: Some(ext_unaligned_multi.proof_bytes.clone()),
        slice_bytes: Some(ext_unaligned_multi.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(ext_unaligned_multi.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(ext_unaligned_multi.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });
    let view_keyed = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Keyed)),
        root: Some(ext_keyed.root.into_merkle_root()),
        total_byte_length: Some(ext_keyed.total_byte_length),
        slice_start: Some(ext_keyed.slice_start),
        first_leaf_index: Some(ext_keyed.first_leaf_index),
        spanned_leaf_count: Some(ext_keyed.spanned_leaf_count),
        final_leaf_byte_length: Some(ext_keyed.final_leaf_byte_length),
        proof_bytes: Some(ext_keyed.proof_bytes.clone()),
        slice_bytes: Some(ext_keyed.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(ext_keyed.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(ext_keyed.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });
    let view_4mib = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        root: Some(ext_4mib_piece.root.into_merkle_root()),
        total_byte_length: Some(ext_4mib_piece.total_byte_length),
        slice_start: Some(ext_4mib_piece.slice_start),
        first_leaf_index: Some(ext_4mib_piece.first_leaf_index),
        spanned_leaf_count: Some(ext_4mib_piece.spanned_leaf_count),
        final_leaf_byte_length: Some(ext_4mib_piece.final_leaf_byte_length),
        proof_bytes: Some(ext_4mib_piece.proof_bytes.clone()),
        slice_bytes: Some(ext_4mib_piece.slice_bytes.clone()),
        leading_leaf_prefix_bytes: Some(ext_4mib_piece.leading_leaf_prefix_bytes.clone()),
        trailing_leaf_suffix_bytes: Some(ext_4mib_piece.trailing_leaf_suffix_bytes.clone()),
        ..Default::default()
    });

    let ver_empty = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &view_empty,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
    );
    let ver_inner = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &view_inner,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
    );
    let ver_multi = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &view_multi,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
    );
    let ver_keyed = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            Some(&secret),
            &view_keyed,
            CtMerkleVerifySlicePayloadOverrides {
                compression_mode: Some(CtMerkleTreeCompressionMode::KeyedKmac256_512),
                ..Default::default()
            },
        )),
    );
    let ver_4mib = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &view_4mib,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
    );

    // Assert
    assert!(ext_empty.slice_bytes.is_empty());
    assert!(ext_empty.leading_leaf_prefix_bytes.is_empty());
    assert!(ext_empty.trailing_leaf_suffix_bytes.is_empty());
    assert_eq!(ext_empty.proof_bytes, 0_u64.to_le_bytes());

    assert_eq!(
        ext_inner_single.leading_leaf_prefix_bytes,
        &partial_obj[0..100]
    );
    assert_eq!(ext_inner_single.slice_bytes, &partial_obj[100..600]);
    assert_eq!(
        ext_inner_single.trailing_leaf_suffix_bytes,
        &partial_obj[600..4_096]
    );

    assert_eq!(ext_unaligned_multi.first_leaf_index, 0);
    assert_eq!(ext_unaligned_multi.spanned_leaf_count, 3);
    assert_eq!(ext_unaligned_multi.final_leaf_byte_length, 700);
    assert_eq!(
        ext_unaligned_multi.leading_leaf_prefix_bytes,
        &partial_obj[0..300]
    );
    assert_eq!(ext_unaligned_multi.slice_bytes, &partial_obj[300..8_500]);
    assert_eq!(
        ext_unaligned_multi.trailing_leaf_suffix_bytes,
        &partial_obj[8_500..]
    );

    assert_eq!(ext_4mib_piece.proof_bytes.len(), 1_416);
    assert!(ext_4mib_piece.leading_leaf_prefix_bytes.is_empty());
    assert!(ext_4mib_piece.trailing_leaf_suffix_bytes.is_empty());

    assert_eq!(
        ver_empty,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            CtMerkleVerifiedSliceSummary {
                root: built_empty.root,
                total_byte_length: 0,
                slice_start: 0,
                slice_byte_length: 0,
                first_leaf_index: 0,
                spanned_leaf_count: 1,
                final_leaf_byte_length: 0,
            }
        ))
    );
    assert_eq!(
        ver_inner,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            CtMerkleVerifiedSliceSummary {
                root: built_partial.root,
                total_byte_length: built_partial.total_byte_length,
                slice_start: 100,
                slice_byte_length: 500,
                first_leaf_index: 0,
                spanned_leaf_count: 1,
                final_leaf_byte_length: 4_096,
            }
        ))
    );
    assert_eq!(
        ver_multi,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            CtMerkleVerifiedSliceSummary {
                root: built_partial.root,
                total_byte_length: built_partial.total_byte_length,
                slice_start: 300,
                slice_byte_length: 8_200,
                first_leaf_index: 0,
                spanned_leaf_count: 3,
                final_leaf_byte_length: 700,
            }
        ))
    );
    assert_eq!(
        ver_keyed,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            CtMerkleVerifiedSliceSummary {
                root: built_keyed.root,
                total_byte_length: built_keyed.total_byte_length,
                slice_start: 4_000,
                slice_byte_length: 4_500,
                first_leaf_index: 0,
                spanned_leaf_count: 3,
                final_leaf_byte_length: 700,
            }
        ))
    );
    assert_eq!(
        ver_4mib,
        Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
            CtMerkleVerifiedSliceSummary {
                root: built_4mib.root,
                total_byte_length: built_4mib.total_byte_length,
                slice_start: piece_start,
                slice_byte_length: 16_384,
                first_leaf_index: 20,
                spanned_leaf_count: 4,
                final_leaf_byte_length: 4_096,
            }
        ))
    );
} // extract_and_verify_slice_round_trip_aligned_unaligned_keyed_and_4mib_16kib_piece
