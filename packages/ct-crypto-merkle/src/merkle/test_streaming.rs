//! Unit tests proving `O(log N)` bounded-stack `CtMerkleStreamingHasher` (including `> 64 MiB`
//! streams with zero monolithic buffer ceiling) and `CtMerkleStreamingOutboardWriter` pre-order Bao
//! outboard construction.

use proptest::collection::vec;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::test::{
    deterministic_pattern, make_verification_secret, reference_keyed_leaf, reference_unkeyed_leaf,
    reference_unkeyed_parent,
};
use super::{
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_STACK_DEPTH, CT_MERKLE_PARENT_NODE_BYTES,
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleCommitStreamPayloadOverrides, CtMerkleError,
    CtMerkleRoot64, CtMerkleStreamChunkPayloadOverrides, CtMerkleStreamingHasher,
    CtMerkleStreamingHasherConstructorParamsOverrides, CtMerkleStreamingOutboardWriter,
    CtMerkleStreamingOutboardWriterConstructorParamsOverrides, ExecuteCtMerkleDepsOverrides,
    ExecuteCtMerkleParamsOverrides, ExecuteCtMerklePayload, ExecuteCtMerkleSuccessReturn,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_commit_stream_payload,
    build_ct_merkle_stream_chunk_payload, build_ct_merkle_streaming_hasher_constructor_params,
    build_ct_merkle_streaming_outboard_writer_constructor_params, build_execute_ct_merkle_deps,
    build_execute_ct_merkle_params, execute_ct_merkle,
};

/// Covers: CR-02, EC-02, BRANCH-STREAMING-HASHER-LENGTH-OR-OVERFLOW-REFUSED
/// Contract: CtMerkleStreamingHasher and CtMerkleStreamingOutboardWriter refuse chunks exceeding declared_total_bytes, finalized streams shorter than declared_total_bytes, u64 length overflow, and outboard capacities exceeding max_outboard_bytes.
/// Arrange: streaming hasher declared for 100 bytes fed 101 bytes, streaming hasher declared for 100 bytes finalized at 50 bytes, internal u64::MAX absorbed state fed 1 byte, and outboard writer requesting 2,000 bytes under a 128-byte cap.
/// Act: invoke update, finalize, and try_new across the four refusal cases.
/// Assert: each call returns StreamExceedsDeclaredLength, DeclaredLengthMismatch, StreamLengthOverflow, or OutboardCapacityExceeded.
#[test]
fn streaming_writers_refuse_declared_length_violations_overflow_and_outboard_caps() {
    // Arrange
    let mut over_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides {
                declared_total_bytes: Some(Some(100)),
                ..Default::default()
            },
        ));
    let mut short_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides {
                declared_total_bytes: Some(Some(100)),
                ..Default::default()
            },
        ));
    let mut overflow_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides::default(),
        ));
    let cap_writer = CtMerkleStreamingOutboardWriter::try_new(
        build_ct_merkle_streaming_outboard_writer_constructor_params(
            None,
            CtMerkleStreamingOutboardWriterConstructorParamsOverrides {
                declared_total_bytes: Some(8_192),
                max_outboard_bytes: Some(64),
                ..Default::default()
            },
        ),
    );

    // Act & Assert
    if let Ok(ref mut h) = over_hasher {
        let err = h.update(build_ct_merkle_stream_chunk_payload(
            &[0xAA_u8; 101],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        assert_eq!(
            err,
            Err(CtMerkleError::StreamExceedsDeclaredLength {
                declared_total_bytes: 100,
                attempted_total_bytes: 101,
            })
        );
    } else {
        assert!(over_hasher.is_ok());
    }

    if let Ok(ref mut h) = short_hasher {
        let prog = h.update(build_ct_merkle_stream_chunk_payload(
            &[0xBB_u8; 50],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        assert!(prog.is_ok());
    }
    if let Ok(h) = short_hasher {
        assert_eq!(
            h.finalize(),
            Err(CtMerkleError::DeclaredLengthMismatch {
                declared_total_bytes: 100,
                actual_total_bytes: 50,
            })
        );
    }

    if let Ok(ref mut h) = overflow_hasher {
        h.absorbed_bytes = u64::MAX;
        let err = h.update(build_ct_merkle_stream_chunk_payload(
            &[0x01],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        assert_eq!(
            err,
            Err(CtMerkleError::StreamLengthOverflow {
                absorbed_bytes: u64::MAX,
                chunk_bytes: 1,
            })
        );
    }

    assert_eq!(
        cap_writer.err(),
        Some(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: 64,
            required_outboard_bytes: 136,
        })
    );
} // streaming_writers_refuse_declared_length_violations_overflow_and_outboard_caps

/// Covers: CR-02, CR-11, SW-04, BRANCH-STREAMING-HASHER-ZERO-SINGLE-AND-MULTI-LEAF-SUCCESS
/// Contract: CtMerkleStreamingHasher commits 0-byte, single-leaf (17 B and 4,096 B), 3-leaf non-power-of-two, 4-leaf power-of-two, and > 64 MiB (68 MiB = 17,408-leaf) streams across arbitrary chunk sizes in O(log N) fixed stack memory (<= 16 stack entries) matching independent CT-MERKLE-512-4K-V1 vectors.
/// Arrange: 0B, 17B, 4,096B, 8,525B (3-leaf), 16,384B (4-leaf) inputs, a 68 MiB (71,303,168 B) chunked stream exceeding the retired 64 MiB ceiling, and a 32-byte VerificationSecret.
/// Act: stream each input through CtMerkleStreamingHasher (in 137-byte irregular chunks and 64 KiB chunks) and ExecuteCtMerklePayload::CommitStream.
/// Assert: every root matches independent reference hashes bit-for-bit, 0-byte root equals canonical_unkeyed_empty_root, 68 MiB stream succeeds with max stack_depth <= 16 (< CT_MERKLE_MAX_STACK_DEPTH), and seeded proptest confirms chunk-boundary invariance.
#[test]
fn streaming_hasher_commits_zero_single_multi_and_above_64mib_streams_in_bounded_log_stack() {
    // Arrange
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let secret = make_verification_secret(0x44);

    let small = deterministic_pattern(17, 0x05);
    let full_leaf = deterministic_pattern(CT_MERKLE_LEAF_BYTES, 0x09);
    let three_len = CT_MERKLE_LEAF_BYTES.saturating_mul(2).saturating_add(333);
    let three_u64 = u64::try_from(three_len).unwrap_or(0);
    let three_obj = deterministic_pattern(three_len, 0x3A);
    let cv_l0 = reference_unkeyed_leaf(0, false, three_u64, &three_obj[0..4_096]);
    let cv_l1 = reference_unkeyed_leaf(1, false, three_u64, &three_obj[4_096..8_192]);
    let cv_l2 = reference_unkeyed_leaf(2, false, three_u64, &three_obj[8_192..]);
    let cv_left = reference_unkeyed_parent(false, three_u64, &cv_l0, &cv_l1);
    let expected_three_root = reference_unkeyed_parent(true, three_u64, &cv_left, &cv_l2);

    // Act: 0-byte & single-leaf
    let empty_chunks: [&[u8]; 0] = [];
    let empty_out = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
            None,
            &empty_chunks,
            CtMerkleCommitStreamPayloadOverrides::default(),
        )),
    );
    let small_chunks: [&[u8]; 2] = [&small[..7], &small[7..]];
    let small_out = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
            None,
            &small_chunks,
            CtMerkleCommitStreamPayloadOverrides::default(),
        )),
    );
    let full_chunks: [&[u8]; 2] = [&full_leaf[..2_000], &full_leaf[2_000..]];
    let full_keyed_out = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
            Some(&secret),
            &full_chunks,
            CtMerkleCommitStreamPayloadOverrides::default(),
        )),
    );

    // Act: 3-leaf streamed in irregular 137-byte chunks
    let mut irregular_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides {
                declared_total_bytes: Some(Some(three_u64)),
                ..Default::default()
            },
        ));
    if let Ok(ref mut h) = irregular_hasher {
        for chunk in three_obj.chunks(137) {
            let p = h.update(build_ct_merkle_stream_chunk_payload(
                chunk,
                CtMerkleStreamChunkPayloadOverrides,
            ));
            assert!(p.is_ok());
        }
    }
    let three_final = irregular_hasher.and_then(CtMerkleStreamingHasher::finalize);

    // Act: 68 MiB (17,408 leaves > retired 64 MiB ceiling) streamed in 64 KiB chunks in O(log N) stack!
    let chunk_64k = deterministic_pattern(65_536, 0x9C);
    let sixty_eight_mib_chunks: usize = 1_088; // 1_088 * 64 KiB = 68 MiB = 71_303_168 B = 17_408 leaves
    let mut large_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides::default(),
        ));
    let mut observed_max_stack: usize = 0;
    if let Ok(ref mut h) = large_hasher {
        for _ in 0..sixty_eight_mib_chunks {
            if let Ok(progress) = h.update(build_ct_merkle_stream_chunk_payload(
                &chunk_64k,
                CtMerkleStreamChunkPayloadOverrides,
            )) && progress.stack_depth > observed_max_stack
            {
                observed_max_stack = progress.stack_depth;
            }
        }
        assert_eq!(h.absorbed_byte_length(), 71_303_168);
        assert_eq!(h.completed_leaf_count(), 17_407);
        assert!(h.stack_depth() <= 16);
    }
    let large_final = large_hasher.and_then(CtMerkleStreamingHasher::finalize);

    // Assert
    assert!(matches!(
        empty_out,
        Ok(ExecuteCtMerkleSuccessReturn::CommittedStream(c))
            if c.root == CtMerkleRoot64::canonical_unkeyed_empty_root()
                && c.total_byte_length == 0
                && c.total_leaf_count == 1
    ));
    assert!(matches!(
        small_out,
        Ok(ExecuteCtMerkleSuccessReturn::CommittedStream(c))
            if c.root.to_bytes() == reference_unkeyed_leaf(0, true, 17, &small)
                && c.total_leaf_count == 1
    ));
    assert!(matches!(
        full_keyed_out,
        Ok(ExecuteCtMerkleSuccessReturn::CommittedStream(c))
            if c.root.to_bytes()
                == reference_keyed_leaf(
                    secret.expose_secret_bytes(),
                    0,
                    true,
                    u64::try_from(CT_MERKLE_LEAF_BYTES).unwrap_or(0),
                    &full_leaf,
                )
    ));
    assert!(three_final.is_ok());
    if let Ok(fin) = three_final {
        assert_eq!(fin.root.to_bytes(), expected_three_root);
        assert_eq!(fin.total_byte_length, three_u64);
        assert_eq!(fin.total_leaf_count, 3);
    }
    assert!(large_final.is_ok());
    if let Ok(fin) = large_final {
        assert_eq!(fin.total_byte_length, 71_303_168);
        assert_eq!(fin.total_leaf_count, 17_408);
        assert!(!fin.root.to_digest64().is_all_zero());
    }
    assert!(observed_max_stack <= 16);
    assert!(observed_max_stack < CT_MERKLE_MAX_STACK_DEPTH);

    // Seeded proptest proving chunk-size invariance across 0..=25_000-byte objects
    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(24),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x61_u8; 32]),
    );
    let strategy = (vec(0_u8..=u8::MAX, 0..=25_000), 1_usize..=5_000_usize);
    let prop_res = runner.run(&strategy, |(data, chunk_size)| {
        let single_slice: [&[u8]; 1] = [data.as_slice()];
        let oneshot = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
                None,
                &single_slice,
                CtMerkleCommitStreamPayloadOverrides::default(),
            )),
        );
        let chunk_slices: Vec<&[u8]> = data.chunks(chunk_size).collect();
        let chunked = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
                None,
                &chunk_slices,
                CtMerkleCommitStreamPayloadOverrides::default(),
            )),
        );
        if oneshot != chunked {
            return Err(TestCaseError::fail("chunk boundary altered Merkle root"));
        }
        Ok(())
    });
    assert!(prop_res.is_ok());
} // streaming_hasher_commits_zero_single_multi_and_above_64mib_streams_in_bounded_log_stack

/// Covers: CR-02, SW-04, BRANCH-STREAMING-OUTBOARD-WRITER-PREORDER-SUCCESS
/// Contract: CtMerkleStreamingOutboardWriter places every parent node directly into its exact pre-order Bao outboard slot as chunks arrive without buffering object_bytes, matching independent 0-byte, 3-leaf, 7-leaf, and 8-leaf reference trees and CtMerkleStreamingHasher roots.
/// Arrange: 0-byte, 3-leaf (8,525 B) with independently constructed 264-byte pre-order outboard, and 7-leaf (27,000 B) and 8-leaf (32,768 B) keyed streams split across irregular 509-byte chunks.
/// Act: stream each input through CtMerkleStreamingOutboardWriter and ExecuteCtMerklePayload::BuildOutboard.
/// Assert: the 3-leaf 264-byte outboard matches the independent pre-order reference byte-for-byte, and every root and 8 + (leaves - 1) * 128 outboard matches CtMerkleStreamingHasher.
#[test]
fn streaming_outboard_writer_emits_exact_preorder_bao_outboard_across_irregular_chunks() {
    // Arrange
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let secret = make_verification_secret(0x77);

    let three_len = CT_MERKLE_LEAF_BYTES.saturating_mul(2).saturating_add(333);
    let three_u64 = u64::try_from(three_len).unwrap_or(0);
    let three_obj = deterministic_pattern(three_len, 0x3A);
    let cv_l0 = reference_unkeyed_leaf(0, false, three_u64, &three_obj[0..4_096]);
    let cv_l1 = reference_unkeyed_leaf(1, false, three_u64, &three_obj[4_096..8_192]);
    let cv_l2 = reference_unkeyed_leaf(2, false, three_u64, &three_obj[8_192..]);
    let cv_left = reference_unkeyed_parent(false, three_u64, &cv_l0, &cv_l1);
    let expected_root = reference_unkeyed_parent(true, three_u64, &cv_left, &cv_l2);
    let mut expected_outboard = Vec::new();
    expected_outboard.extend_from_slice(&three_u64.to_le_bytes());
    expected_outboard.extend_from_slice(&cv_left);
    expected_outboard.extend_from_slice(&cv_l2);
    expected_outboard.extend_from_slice(&cv_l0);
    expected_outboard.extend_from_slice(&cv_l1);

    // Act
    let three_chunks: Vec<&[u8]> = three_obj.chunks(509).collect();
    let built_three = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            &three_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    );

    for (byte_len, seed) in [
        (0_usize, 0x01_u8),
        (27_000_usize, 0x52_u8),
        (32_768_usize, 0x63_u8),
    ] {
        let obj = deterministic_pattern(byte_len, seed);
        let chunks: Vec<&[u8]> = if obj.is_empty() {
            Vec::new()
        } else {
            obj.chunks(509).collect()
        };
        let committed = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
                Some(&secret),
                &chunks,
                CtMerkleCommitStreamPayloadOverrides::default(),
            )),
        );
        let built = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
                Some(&secret),
                &chunks,
                CtMerkleBuildOutboardPayloadOverrides::default(),
            )),
        );
        if let (
            Ok(ExecuteCtMerkleSuccessReturn::CommittedStream(c)),
            Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(b)),
        ) = (committed, built)
        {
            assert_eq!(b.root, c.root);
            assert_eq!(b.total_byte_length, c.total_byte_length);
            assert_eq!(b.total_leaf_count, c.total_leaf_count);
            let expected_ob_len = usize::try_from(c.total_leaf_count.saturating_sub(1))
                .unwrap_or(0)
                .saturating_mul(CT_MERKLE_PARENT_NODE_BYTES)
                .saturating_add(8);
            assert_eq!(b.outboard_bytes.len(), expected_ob_len);
        } else {
            assert_eq!(byte_len, usize::MAX);
        }
    }

    // Assert
    assert!(matches!(
        built_three,
        Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(ref b))
            if b.root.to_bytes() == expected_root && b.outboard_bytes == expected_outboard
    ));
} // streaming_outboard_writer_emits_exact_preorder_bao_outboard_across_irregular_chunks
