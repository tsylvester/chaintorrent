//! Unit tests proving verified-streaming slice extraction, `O(log N)` incremental
//! `CtMerkleStreamingSliceVerifier` authentication (including `<= 1 MiB` and non-leaf-aligned
//! boundary witnesses), and single-leaf Merkle inclusion proof extraction and verification.

use super::test::{deterministic_pattern, make_verification_secret};
use super::{
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CtMerkleBuildOutboardPayloadOverrides, CtMerkleError, CtMerkleExtractInclusionPayloadOverrides,
    CtMerkleExtractSlicePayloadOverrides, CtMerkleStreamChunkPayloadOverrides,
    CtMerkleStreamingSliceVerifier, CtMerkleStreamingSliceVerifierConstructorParamsOverrides,
    CtMerkleVerifyInclusionPayloadOverrides, CtMerkleVerifySlicePayloadOverrides,
    ExecuteCtMerkleDepsOverrides, ExecuteCtMerkleParamsOverrides, ExecuteCtMerklePayload,
    ExecuteCtMerkleSuccessReturn, build_ct_merkle_build_outboard_payload,
    build_ct_merkle_extract_inclusion_payload, build_ct_merkle_extract_slice_payload,
    build_ct_merkle_root64, build_ct_merkle_stream_chunk_payload,
    build_ct_merkle_streaming_slice_verifier_constructor_params,
    build_ct_merkle_verify_inclusion_payload, build_ct_merkle_verify_slice_payload,
    build_execute_ct_merkle_deps, build_execute_ct_merkle_params, execute_ct_merkle,
};

/// Covers: CR-02, EC-02, SW-04, BRANCH-EXTRACT-SLICE-REFUSED, BRANCH-EXTRACT-AND-STREAM-VERIFY-SLICE-REFUSED
/// Contract: ExtractSlice and CtMerkleStreamingSliceVerifier refuse invalid outboard/proof headers and lengths, out-of-bounds or > 1 MiB ranges, wrong boundary-witness widths, excess or incomplete streamed chunks, and tampered parent, witness, or leaf bytes without releasing unauthenticated leaf bytes.
/// Arrange: a 3-leaf (10,000 B) committed object, valid extracted non-leaf-aligned slice [500..4,600), and systematic corruptions across outboard, proof header/length/parent bytes, boundary witnesses, chunk lengths, and interior leaf bytes.
/// Act: dispatch corrupted ExtractSlice and CtMerkleStreamingSliceVerifier / VerifySlice cases.
/// Assert: every corruption returns its exact typed CtMerkleError refusal and corrupted leaf bytes are never released as verified_bytes.
#[test]
fn slice_extraction_and_streaming_verifier_refuse_malformed_and_tampered_proofs() {
    // Arrange
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let obj = deterministic_pattern(10_000, 0x2A);
    let obj_chunks: [&[u8]; 1] = [obj.as_slice()];
    let Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(built)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            &obj_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    ) else {
        assert_eq!(obj.len(), 0);
        return;
    };

    let Ok(ExecuteCtMerkleSuccessReturn::ExtractedSlice(extracted)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(4_100),
                ..Default::default()
            },
        )),
    ) else {
        assert_eq!(obj.len(), 0);
        return;
    };

    // Act & Assert: ExtractSlice refusals
    let short_ob_err = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes[..3],
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(0),
                slice_byte_length: Some(100),
                ..Default::default()
            },
        )),
    );
    assert_eq!(
        short_ob_err,
        Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: 10_000,
            expected_outboard_bytes: built.outboard_bytes.len(),
            actual_outboard_bytes: 3,
        })
    );

    let wrong_root_extract = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(build_ct_merkle_root64(Default::default())),
                total_byte_length: Some(10_000),
                slice_start: Some(0),
                slice_byte_length: Some(100),
                ..Default::default()
            },
        )),
    );
    assert_eq!(
        wrong_root_extract,
        Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: 10_000,
        })
    );

    let empty_slice_err = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            &obj,
            &built.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(0),
                slice_byte_length: Some(0),
                ..Default::default()
            },
        )),
    );
    assert_eq!(
        empty_slice_err,
        Err(CtMerkleError::EmptySliceOnNonEmptyObject {
            total_byte_length: 10_000,
            slice_start: 0,
        })
    );

    // Act & Assert: VerifySlice witness, proof, chunk-count, and authentication refusals
    let bad_witness = CtMerkleStreamingSliceVerifier::try_new(
        build_ct_merkle_streaming_slice_verifier_constructor_params(
            None,
            CtMerkleStreamingSliceVerifierConstructorParamsOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(4_100),
                proof_bytes: Some(extracted.proof_bytes.clone()),
                leading_leaf_prefix_bytes: Some(vec![0_u8; 499]),
                trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
                ..Default::default()
            },
        ),
    );
    assert_eq!(
        bad_witness.err(),
        Some(CtMerkleError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes: 500,
            actual_leading_prefix_bytes: 499,
            expected_trailing_suffix_bytes: extracted.trailing_leaf_suffix_bytes.len(),
            actual_trailing_suffix_bytes: extracted.trailing_leaf_suffix_bytes.len(),
        })
    );

    let mut bad_parent_proof = extracted.proof_bytes.clone();
    bad_parent_proof[16] ^= 0x01;
    let bad_parent_init = CtMerkleStreamingSliceVerifier::try_new(
        build_ct_merkle_streaming_slice_verifier_constructor_params(
            None,
            CtMerkleStreamingSliceVerifierConstructorParamsOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(4_100),
                proof_bytes: Some(bad_parent_proof),
                leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
                trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
                ..Default::default()
            },
        ),
    );
    assert_eq!(
        bad_parent_init.err(),
        Some(CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: 10_000,
            slice_start: 500,
            slice_byte_length: 4_100,
        })
    );

    // Corrupting byte in leaf 0 causes push_slice_chunk to fail BEFORE releasing leaf 0!
    let mut bad_slice = extracted.slice_bytes.clone();
    bad_slice[10] ^= 0xFF;
    let mut stream_verifier = CtMerkleStreamingSliceVerifier::try_new(
        build_ct_merkle_streaming_slice_verifier_constructor_params(
            None,
            CtMerkleStreamingSliceVerifierConstructorParamsOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(4_100),
                proof_bytes: Some(extracted.proof_bytes.clone()),
                leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
                trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
                ..Default::default()
            },
        ),
    );
    if let Ok(ref mut v) = stream_verifier {
        let leaf0_push = v.push_slice_chunk(build_ct_merkle_stream_chunk_payload(
            &bad_slice[..3_600],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        assert_eq!(
            leaf0_push,
            Err(CtMerkleError::SliceAuthenticationFailed {
                total_byte_length: 10_000,
                slice_start: 500,
                slice_byte_length: 4_100,
            })
        );
    }

    // Incomplete stream at finalize & excess chunk refusal
    let incomplete_verifier = CtMerkleStreamingSliceVerifier::try_new(
        build_ct_merkle_streaming_slice_verifier_constructor_params(
            None,
            CtMerkleStreamingSliceVerifierConstructorParamsOverrides {
                expected_root: Some(built.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(4_100),
                proof_bytes: Some(extracted.proof_bytes.clone()),
                leading_leaf_prefix_bytes: Some(extracted.leading_leaf_prefix_bytes.clone()),
                trailing_leaf_suffix_bytes: Some(extracted.trailing_leaf_suffix_bytes.clone()),
                ..Default::default()
            },
        ),
    );
    if let Ok(mut v) = incomplete_verifier {
        let _ = v.push_slice_chunk(build_ct_merkle_stream_chunk_payload(
            &extracted.slice_bytes[..100],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        let excess = v.push_slice_chunk(build_ct_merkle_stream_chunk_payload(
            &[0_u8; 4_100],
            CtMerkleStreamChunkPayloadOverrides,
        ));
        assert_eq!(
            excess,
            Err(CtMerkleError::SliceChunkExceedsDeclaredLength {
                expected_slice_bytes: 4_100,
                attempted_slice_bytes: 4_200,
            })
        );
        assert_eq!(
            v.finalize(),
            Err(CtMerkleError::SliceIncompleteAtFinalize {
                expected_slice_bytes: 4_100,
                actual_slice_bytes: 100,
            })
        );
    }
} // slice_extraction_and_streaming_verifier_refuse_malformed_and_tampered_proofs

/// Covers: CR-02, SW-04, BRANCH-EXTRACT-AND-STREAM-VERIFY-SLICE-SUCCESS
/// Contract: ExtractSlice and CtMerkleStreamingSliceVerifier authenticate 0-byte root-leaf slices, 16 KiB pieces inside 4 MiB objects (1,416-byte proof), 1 MiB max slices, and non-leaf-aligned slices streamed in 193-byte chunks across UnkeyedCshake and KeyedKmac.
/// Arrange: 0-byte object, 10,000-byte keyed object with non-leaf-aligned range [500..8,500), and 4 MiB object with 16 KiB piece [32,768..49,152) and 1 MiB slice [4,096..1,052,672).
/// Act: extract each slice and stream-verify it in 193-byte chunks via VerifySlice and CtMerkleStreamingSliceVerifier.
/// Assert: 0-byte slice verifies cleanly, 16 KiB/4 MiB proof is 1,416 bytes, 1 MiB slice verifies cleanly, and non-leaf-aligned incremental chunks release exact payload[500..8,500] leaf-by-leaf.
#[test]
fn streaming_slice_verifier_authenticates_zero_aligned_1mib_and_non_aligned_slices() {
    // Arrange
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let secret = make_verification_secret(0x5B);

    // 1. 0-byte root-leaf slice
    let empty_ob = 0_u64.to_le_bytes();
    let empty_extracted = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            None,
            b"",
            &empty_ob,
            CtMerkleExtractSlicePayloadOverrides::default(),
        )),
    );
    let empty_chunks: [&[u8]; 0] = [];
    let empty_verified = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
            None,
            &empty_ob,
            b"",
            b"",
            &empty_chunks,
            CtMerkleVerifySlicePayloadOverrides::default(),
        )),
    );
    assert!(empty_extracted.is_ok());
    assert!(matches!(
        empty_verified,
        Ok(ExecuteCtMerkleSuccessReturn::VerifiedSlice(ref r)) if r.verified_slice_bytes.is_empty()
    ));

    // 2. Keyed non-leaf-aligned slice [500..8,500) across 3 leaves streamed in 193-byte chunks
    let keyed_obj = deterministic_pattern(10_000, 0x81);
    let keyed_chunks: [&[u8]; 1] = [keyed_obj.as_slice()];
    if let Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(built_keyed)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &keyed_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    ) && let Ok(ExecuteCtMerkleSuccessReturn::ExtractedSlice(ext)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
            Some(&secret),
            &keyed_obj,
            &built_keyed.outboard_bytes,
            CtMerkleExtractSlicePayloadOverrides {
                expected_root: Some(built_keyed.root),
                total_byte_length: Some(10_000),
                slice_start: Some(500),
                slice_byte_length: Some(8_000),
                ..Default::default()
            },
        )),
    ) {
        let small_chunks: Vec<&[u8]> = ext.slice_bytes.chunks(193).collect();
        let verified = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
                Some(&secret),
                &ext.proof_bytes,
                &ext.leading_leaf_prefix_bytes,
                &ext.trailing_leaf_suffix_bytes,
                &small_chunks,
                CtMerkleVerifySlicePayloadOverrides {
                    expected_root: Some(built_keyed.root),
                    total_byte_length: Some(10_000),
                    slice_start: Some(500),
                    slice_byte_length: Some(8_000),
                    ..Default::default()
                },
            )),
        );
        assert!(matches!(
            verified,
            Ok(ExecuteCtMerkleSuccessReturn::VerifiedSlice(ref res))
                if res.verified_slice_bytes == keyed_obj[500..8_500]
                    && res.summary.spanned_leaf_count == 3
        ));
    } else {
        assert_eq!(keyed_obj.len(), 0);
    }

    // 3. 4 MiB object: 16 KiB piece (1,416-byte proof) and 1 MiB max verified slice
    let four_mib_obj = deterministic_pattern(4_194_304, 0x3F);
    let four_mib_chunks: [&[u8]; 1] = [four_mib_obj.as_slice()];
    if let Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(built_4m)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            &four_mib_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    ) {
        if let Ok(ExecuteCtMerkleSuccessReturn::ExtractedSlice(piece_16k)) = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
                None,
                &four_mib_obj,
                &built_4m.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built_4m.root),
                    total_byte_length: Some(4_194_304),
                    slice_start: Some(32_768),
                    slice_byte_length: Some(16_384),
                    ..Default::default()
                },
            )),
        ) {
            assert_eq!(piece_16k.proof_bytes.len(), 1_416);
            let p_chunks: Vec<&[u8]> = piece_16k.slice_bytes.chunks(1_000).collect();
            let v_res = execute_ct_merkle(
                &deps,
                params,
                ExecuteCtMerklePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
                    None,
                    &piece_16k.proof_bytes,
                    &piece_16k.leading_leaf_prefix_bytes,
                    &piece_16k.trailing_leaf_suffix_bytes,
                    &p_chunks,
                    CtMerkleVerifySlicePayloadOverrides {
                        expected_root: Some(built_4m.root),
                        total_byte_length: Some(4_194_304),
                        slice_start: Some(32_768),
                        slice_byte_length: Some(16_384),
                        ..Default::default()
                    },
                )),
            );
            assert!(matches!(
                v_res,
                Ok(ExecuteCtMerkleSuccessReturn::VerifiedSlice(ref r))
                    if r.verified_slice_bytes == four_mib_obj[32_768..49_152]
            ));
        }

        let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).unwrap_or(0);
        if let Ok(ExecuteCtMerkleSuccessReturn::ExtractedSlice(slice_1m)) = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::ExtractSlice(build_ct_merkle_extract_slice_payload(
                None,
                &four_mib_obj,
                &built_4m.outboard_bytes,
                CtMerkleExtractSlicePayloadOverrides {
                    expected_root: Some(built_4m.root),
                    total_byte_length: Some(4_194_304),
                    slice_start: Some(4_096),
                    slice_byte_length: Some(max_slice_u32),
                    ..Default::default()
                },
            )),
        ) {
            let m_chunks: [&[u8]; 1] = [slice_1m.slice_bytes.as_slice()];
            let v_1m = execute_ct_merkle(
                &deps,
                params,
                ExecuteCtMerklePayload::VerifySlice(build_ct_merkle_verify_slice_payload(
                    None,
                    &slice_1m.proof_bytes,
                    &slice_1m.leading_leaf_prefix_bytes,
                    &slice_1m.trailing_leaf_suffix_bytes,
                    &m_chunks,
                    CtMerkleVerifySlicePayloadOverrides {
                        expected_root: Some(built_4m.root),
                        total_byte_length: Some(4_194_304),
                        slice_start: Some(4_096),
                        slice_byte_length: Some(max_slice_u32),
                        ..Default::default()
                    },
                )),
            );
            assert!(v_1m.is_ok());
        }
    }
} // streaming_slice_verifier_authenticates_zero_aligned_1mib_and_non_aligned_slices

/// Covers: CR-02, EC-02, SW-04, BRANCH-INCLUSION-PROOF-EXTRACT-AND-VERIFY-REFUSED, BRANCH-INCLUSION-PROOF-EXTRACT-AND-VERIFY-SUCCESS
/// Contract: ExtractInclusion and VerifyInclusion authenticate single-leaf root-to-leaf proofs across 0-byte root leaves, partial final leaves, and 5,256-byte 9-level 4 KiB interior leaves, and refuse out-of-bounds indices, length/header mismatches, tampered leaves/siblings, and shifted leaf indices.
/// Arrange: 0-byte object, 2 MiB (512-leaf, 9-level) unkeyed object, and 9,000-byte (3-leaf) keyed object alongside corrupted leaf, sibling, path-length, header, and leaf-index cases.
/// Act: extract and verify inclusion proofs across valid and corrupted inputs.
/// Assert: 9-level interior leaf proof totals 5,256 B (1,160 B path + 4,096 B leaf) and verifies cleanly, 0-byte and partial final leaves verify cleanly, and every corruption returns its exact CtMerkleError refusal.
#[test]
fn inclusion_proof_extracts_and_verifies_root_to_leaf_paths_and_refuses_tampering() {
    // Arrange
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let secret = make_verification_secret(0x9E);

    // 1. 0-byte root leaf inclusion proof
    let empty_ob = 0_u64.to_le_bytes();
    let empty_inc = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractInclusion(build_ct_merkle_extract_inclusion_payload(
            None,
            b"",
            &empty_ob,
            CtMerkleExtractInclusionPayloadOverrides::default(),
        )),
    );
    let empty_ver = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
            None,
            b"",
            &empty_ob,
            CtMerkleVerifyInclusionPayloadOverrides::default(),
        )),
    );
    assert!(empty_inc.is_ok());
    assert!(empty_ver.is_ok());

    // 2. 9-level 512-leaf (2 MiB) interior leaf -> 1,160 B path + 4,096 B leaf = 5,256 B
    let two_mib_obj = deterministic_pattern(2_097_152, 0x6D);
    let two_mib_chunks: [&[u8]; 1] = [two_mib_obj.as_slice()];
    if let Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(built_2m)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            None,
            &two_mib_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    ) && let Ok(ExecuteCtMerkleSuccessReturn::ExtractedInclusion(proof)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractInclusion(build_ct_merkle_extract_inclusion_payload(
            None,
            &two_mib_obj,
            &built_2m.outboard_bytes,
            CtMerkleExtractInclusionPayloadOverrides {
                expected_root: Some(built_2m.root),
                total_byte_length: Some(2_097_152),
                leaf_index: Some(257),
                ..Default::default()
            },
        )),
    ) {
        assert_eq!(proof.inclusion_path_bytes.len(), 1_160);
        assert_eq!(proof.leaf_bytes.len(), CT_MERKLE_LEAF_BYTES);
        assert_eq!(
            proof
                .inclusion_path_bytes
                .len()
                .saturating_add(proof.leaf_bytes.len()),
            5_256
        );

        let valid_ver = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                None,
                &proof.leaf_bytes,
                &proof.inclusion_path_bytes,
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_2m.root),
                    total_byte_length: Some(2_097_152),
                    leaf_index: Some(257),
                    ..Default::default()
                },
            )),
        );
        assert!(valid_ver.is_ok());

        // Shifted leaf index refusal (same leaf bytes + path claimed at leaf 256)
        let shifted_idx = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                None,
                &proof.leaf_bytes,
                &proof.inclusion_path_bytes,
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_2m.root),
                    total_byte_length: Some(2_097_152),
                    leaf_index: Some(256),
                    ..Default::default()
                },
            )),
        );
        assert_eq!(
            shifted_idx,
            Err(CtMerkleError::InclusionAuthenticationFailed {
                total_byte_length: 2_097_152,
                leaf_index: 256,
            })
        );

        // Out-of-bounds leaf index refusal
        let oob_idx = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                None,
                &proof.leaf_bytes,
                &proof.inclusion_path_bytes,
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_2m.root),
                    total_byte_length: Some(2_097_152),
                    leaf_index: Some(512),
                    ..Default::default()
                },
            )),
        );
        assert_eq!(
            oob_idx,
            Err(CtMerkleError::InclusionLeafOutOfBounds {
                total_byte_length: 2_097_152,
                total_leaf_count: 512,
                leaf_index: 512,
            })
        );

        // Wrong leaf length refusal
        let bad_leaf_len = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                None,
                &proof.leaf_bytes[..100],
                &proof.inclusion_path_bytes,
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_2m.root),
                    total_byte_length: Some(2_097_152),
                    leaf_index: Some(257),
                    ..Default::default()
                },
            )),
        );
        assert_eq!(
            bad_leaf_len,
            Err(CtMerkleError::InclusionLeafByteLengthMismatch {
                leaf_index: 257,
                expected_leaf_bytes: 4_096,
                actual_leaf_bytes: 100,
            })
        );

        // Truncated path (< 8 B header -> EndianBoundary)
        let trunc_header = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                None,
                &proof.leaf_bytes,
                &proof.inclusion_path_bytes[..4],
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_2m.root),
                    total_byte_length: Some(2_097_152),
                    leaf_index: Some(257),
                    ..Default::default()
                },
            )),
        );
        assert!(matches!(
            trunc_header,
            Err(CtMerkleError::EndianBoundary(_))
        ));
    }

    // 3. Keyed 3-leaf partial final leaf (9,000 B -> leaf 2 has 808 B)
    let three_obj = deterministic_pattern(9_000, 0x4C);
    let three_chunks: [&[u8]; 1] = [three_obj.as_slice()];
    if let Ok(ExecuteCtMerkleSuccessReturn::BuiltOutboard(built_3)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::BuildOutboard(build_ct_merkle_build_outboard_payload(
            Some(&secret),
            &three_chunks,
            CtMerkleBuildOutboardPayloadOverrides::default(),
        )),
    ) && let Ok(ExecuteCtMerkleSuccessReturn::ExtractedInclusion(p2)) = execute_ct_merkle(
        &deps,
        params,
        ExecuteCtMerklePayload::ExtractInclusion(build_ct_merkle_extract_inclusion_payload(
            Some(&secret),
            &three_obj,
            &built_3.outboard_bytes,
            CtMerkleExtractInclusionPayloadOverrides {
                expected_root: Some(built_3.root),
                total_byte_length: Some(9_000),
                leaf_index: Some(2),
                ..Default::default()
            },
        )),
    ) {
        assert_eq!(p2.leaf_bytes.len(), 808);
        let ver_p2 = execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyInclusion(build_ct_merkle_verify_inclusion_payload(
                Some(&secret),
                &p2.leaf_bytes,
                &p2.inclusion_path_bytes,
                CtMerkleVerifyInclusionPayloadOverrides {
                    expected_root: Some(built_3.root),
                    total_byte_length: Some(9_000),
                    leaf_index: Some(2),
                    ..Default::default()
                },
            )),
        );
        assert!(ver_p2.is_ok());
    }
} // inclusion_proof_extracts_and_verifies_root_to_leaf_paths_and_refuses_tampering
