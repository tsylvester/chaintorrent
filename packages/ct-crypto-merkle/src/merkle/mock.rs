//! Reusable `test-support` builders and standalone `mock_execute_ct_merkle` for [`super`].

use ct_boundary_wrappers::secret_wrapper::SecretWrapper;

use super::interface::{
    BoundedOutboardLengthParams, CT_MERKLE_CHAINING_VALUE_BYTES,
    CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES, CT_MERKLE_HEADER_BYTES,
    CtMerkleCompressionMode, CtMerkleLeafPositionParams, CtMerkleRoot64,
    CtMerkleRoot64ConstructorParams, CtMerkleSliceGeometry, CtMerkleSliceRangeParams,
    VerifyEmptyStreamRootParams,
};
use super::interface_ops::{
    CtMerkleBuildOutboardPayload, CtMerkleBuiltOutboard, CtMerkleCommitStreamPayload,
    CtMerkleExtractInclusionPayload, CtMerkleExtractSlicePayload, CtMerkleExtractedSlice,
    CtMerkleFinalizedCommitment, CtMerkleFinalizedSliceVerification, CtMerkleInclusionProof,
    CtMerkleStreamChunkPayload, CtMerkleStreamProgress, CtMerkleStreamingHasherConstructorParams,
    CtMerkleStreamingOutboardWriterConstructorParams,
    CtMerkleStreamingSliceVerifierConstructorParams, CtMerkleVerifiedChunk,
    CtMerkleVerifiedInclusionSummary, CtMerkleVerifiedSliceResult, CtMerkleVerifiedSliceSummary,
    CtMerkleVerifyEmptyRootPayload, CtMerkleVerifyInclusionPayload, CtMerkleVerifySlicePayload,
    ExecuteCtMerkleDeps, ExecuteCtMerkleParams, ExecuteCtMerklePayload, ExecuteCtMerkleReturn,
    ExecuteCtMerkleSuccessReturn,
};

const DEFAULT_ROOT_FILL_BYTE: u8 = 0x7E;

fn mode_for_secret(secret: Option<&SecretWrapper>) -> CtMerkleCompressionMode {
    if secret.is_some() {
        CtMerkleCompressionMode::KeyedKmac
    } else {
        CtMerkleCompressionMode::UnkeyedCshake
    }
}

fn sum_chunk_lengths(chunks: &[&[u8]]) -> u64 {
    let mut total: u64 = 0;
    for chunk in chunks {
        let len_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        total = total.saturating_add(len_u64);
    }
    total
}

/// Optional field overrides for [`build_ct_merkle_root64_constructor_params`] and
/// [`build_ct_merkle_root64`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleRoot64ConstructorParamsOverrides {
    /// Optional replacement non-zero `64`-byte root array.
    pub bytes: Option<[u8; CT_MERKLE_CHAINING_VALUE_BYTES]>,
}

/// Builds valid [`CtMerkleRoot64ConstructorParams`].
#[must_use]
pub fn build_ct_merkle_root64_constructor_params(
    overrides: CtMerkleRoot64ConstructorParamsOverrides,
) -> CtMerkleRoot64ConstructorParams {
    CtMerkleRoot64ConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_ROOT_FILL_BYTE; CT_MERKLE_CHAINING_VALUE_BYTES]),
    }
}

/// Builds a valid non-zero [`CtMerkleRoot64`].
#[must_use]
pub fn build_ct_merkle_root64(
    overrides: CtMerkleRoot64ConstructorParamsOverrides,
) -> CtMerkleRoot64 {
    let params = build_ct_merkle_root64_constructor_params(overrides);
    CtMerkleRoot64::try_new(params)
        .unwrap_or_else(|_| CtMerkleRoot64::canonical_unkeyed_empty_root())
}

/// Optional field overrides for [`build_verify_empty_stream_root_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyEmptyStreamRootParamsOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
}

/// Builds [`VerifyEmptyStreamRootParams`] over handed `verification_secret`.
#[must_use]
pub fn build_verify_empty_stream_root_params<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    overrides: VerifyEmptyStreamRootParamsOverrides,
) -> VerifyEmptyStreamRootParams<'a> {
    VerifyEmptyStreamRootParams {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
    }
}

/// Optional field overrides for [`build_bounded_outboard_length_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BoundedOutboardLengthParamsOverrides {
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `max_outboard_bytes`.
    pub max_outboard_bytes: Option<usize>,
}

/// Builds [`BoundedOutboardLengthParams`].
#[must_use]
pub fn build_bounded_outboard_length_params(
    overrides: BoundedOutboardLengthParamsOverrides,
) -> BoundedOutboardLengthParams {
    BoundedOutboardLengthParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(0),
        max_outboard_bytes: overrides
            .max_outboard_bytes
            .unwrap_or(CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES),
    }
}

/// Optional field overrides for [`build_ct_merkle_leaf_position_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleLeafPositionParamsOverrides {
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
}

/// Builds [`CtMerkleLeafPositionParams`].
#[must_use]
pub fn build_ct_merkle_leaf_position_params(
    overrides: CtMerkleLeafPositionParamsOverrides,
) -> CtMerkleLeafPositionParams {
    CtMerkleLeafPositionParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(4_096),
        leaf_index: overrides.leaf_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_ct_merkle_slice_range_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleSliceRangeParamsOverrides {
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
}

/// Builds [`CtMerkleSliceRangeParams`].
#[must_use]
pub fn build_ct_merkle_slice_range_params(
    overrides: CtMerkleSliceRangeParamsOverrides,
) -> CtMerkleSliceRangeParams {
    CtMerkleSliceRangeParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(4_096),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(4_096),
    }
}

/// Optional field overrides for [`build_ct_merkle_slice_geometry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleSliceGeometryOverrides {
    /// Optional replacement `first_leaf_index`.
    pub first_leaf_index: Option<u64>,
    /// Optional replacement `last_leaf_index`.
    pub last_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub final_leaf_byte_length: Option<u32>,
    /// Optional replacement `leading_leaf_prefix_bytes`.
    pub leading_leaf_prefix_bytes: Option<usize>,
    /// Optional replacement `trailing_leaf_suffix_bytes`.
    pub trailing_leaf_suffix_bytes: Option<usize>,
    /// Optional replacement `expected_proof_bytes`.
    pub expected_proof_bytes: Option<usize>,
}

/// Builds [`CtMerkleSliceGeometry`].
#[must_use]
pub fn build_ct_merkle_slice_geometry(
    overrides: CtMerkleSliceGeometryOverrides,
) -> CtMerkleSliceGeometry {
    CtMerkleSliceGeometry {
        first_leaf_index: overrides.first_leaf_index.unwrap_or(0),
        last_leaf_index: overrides.last_leaf_index.unwrap_or(0),
        spanned_leaf_count: overrides.spanned_leaf_count.unwrap_or(1),
        final_leaf_byte_length: overrides.final_leaf_byte_length.unwrap_or(0),
        leading_leaf_prefix_bytes: overrides.leading_leaf_prefix_bytes.unwrap_or(0),
        trailing_leaf_suffix_bytes: overrides.trailing_leaf_suffix_bytes.unwrap_or(0),
        expected_proof_bytes: overrides
            .expected_proof_bytes
            .unwrap_or(CT_MERKLE_HEADER_BYTES),
    }
}

/// Optional field overrides for [`build_ct_merkle_streaming_hasher_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleStreamingHasherConstructorParamsOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `declared_total_bytes`.
    pub declared_total_bytes: Option<Option<u64>>,
}

/// Builds [`CtMerkleStreamingHasherConstructorParams`] over handed `verification_secret`.
#[must_use]
pub fn build_ct_merkle_streaming_hasher_constructor_params<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    overrides: CtMerkleStreamingHasherConstructorParamsOverrides,
) -> CtMerkleStreamingHasherConstructorParams<'a> {
    CtMerkleStreamingHasherConstructorParams {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        declared_total_bytes: overrides.declared_total_bytes.unwrap_or(None),
    }
}

/// Empty overrides for [`build_ct_merkle_stream_chunk_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleStreamChunkPayloadOverrides;

/// Builds [`CtMerkleStreamChunkPayload`] over handed `chunk_bytes`.
#[must_use]
pub fn build_ct_merkle_stream_chunk_payload<'a>(
    chunk_bytes: &'a [u8],
    _overrides: CtMerkleStreamChunkPayloadOverrides,
) -> CtMerkleStreamChunkPayload<'a> {
    CtMerkleStreamChunkPayload { chunk_bytes }
}

/// Optional field overrides for [`build_ct_merkle_stream_progress`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleStreamProgressOverrides {
    /// Optional replacement `absorbed_byte_length`.
    pub absorbed_byte_length: Option<u64>,
    /// Optional replacement `completed_leaf_count`.
    pub completed_leaf_count: Option<u64>,
    /// Optional replacement `stack_depth`.
    pub stack_depth: Option<usize>,
}

/// Builds [`CtMerkleStreamProgress`].
#[must_use]
pub fn build_ct_merkle_stream_progress(
    overrides: CtMerkleStreamProgressOverrides,
) -> CtMerkleStreamProgress {
    CtMerkleStreamProgress {
        absorbed_byte_length: overrides.absorbed_byte_length.unwrap_or(0),
        completed_leaf_count: overrides.completed_leaf_count.unwrap_or(0),
        stack_depth: overrides.stack_depth.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_ct_merkle_finalized_commitment`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleFinalizedCommitmentOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `total_leaf_count`.
    pub total_leaf_count: Option<u64>,
}

/// Builds [`CtMerkleFinalizedCommitment`].
#[must_use]
pub fn build_ct_merkle_finalized_commitment(
    overrides: CtMerkleFinalizedCommitmentOverrides,
) -> CtMerkleFinalizedCommitment {
    CtMerkleFinalizedCommitment {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(0),
        total_leaf_count: overrides.total_leaf_count.unwrap_or(1),
    }
}

/// Optional field overrides for
/// [`build_ct_merkle_streaming_outboard_writer_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleStreamingOutboardWriterConstructorParamsOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `declared_total_bytes`.
    pub declared_total_bytes: Option<u64>,
    /// Optional replacement `max_outboard_bytes`.
    pub max_outboard_bytes: Option<usize>,
}

/// Builds [`CtMerkleStreamingOutboardWriterConstructorParams`] over handed `verification_secret`.
#[must_use]
pub fn build_ct_merkle_streaming_outboard_writer_constructor_params<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    overrides: CtMerkleStreamingOutboardWriterConstructorParamsOverrides,
) -> CtMerkleStreamingOutboardWriterConstructorParams<'a> {
    CtMerkleStreamingOutboardWriterConstructorParams {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        declared_total_bytes: overrides.declared_total_bytes.unwrap_or(0),
        max_outboard_bytes: overrides
            .max_outboard_bytes
            .unwrap_or(CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES),
    }
}

/// Optional field overrides for [`build_ct_merkle_built_outboard`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleBuiltOutboardOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `total_leaf_count`.
    pub total_leaf_count: Option<u64>,
    /// Optional replacement `outboard_bytes`.
    pub outboard_bytes: Option<Vec<u8>>,
}

/// Builds [`CtMerkleBuiltOutboard`].
#[must_use]
pub fn build_ct_merkle_built_outboard(
    overrides: CtMerkleBuiltOutboardOverrides,
) -> CtMerkleBuiltOutboard {
    let total_byte_length = overrides.total_byte_length.unwrap_or(0);
    CtMerkleBuiltOutboard {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length,
        total_leaf_count: overrides.total_leaf_count.unwrap_or(1),
        outboard_bytes: overrides
            .outboard_bytes
            .unwrap_or_else(|| total_byte_length.to_le_bytes().to_vec()),
    }
}

/// Optional field overrides for
/// [`build_ct_merkle_streaming_slice_verifier_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleStreamingSliceVerifierConstructorParamsOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `expected_root`.
    pub expected_root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
    /// Optional replacement `proof_bytes`.
    pub proof_bytes: Option<Vec<u8>>,
    /// Optional replacement `leading_leaf_prefix_bytes`.
    pub leading_leaf_prefix_bytes: Option<Vec<u8>>,
    /// Optional replacement `trailing_leaf_suffix_bytes`.
    pub trailing_leaf_suffix_bytes: Option<Vec<u8>>,
}

/// Builds [`CtMerkleStreamingSliceVerifierConstructorParams`] over handed `verification_secret`.
#[must_use]
pub fn build_ct_merkle_streaming_slice_verifier_constructor_params<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    overrides: CtMerkleStreamingSliceVerifierConstructorParamsOverrides,
) -> CtMerkleStreamingSliceVerifierConstructorParams<'a> {
    let total_byte_length = overrides.total_byte_length.unwrap_or(0);
    CtMerkleStreamingSliceVerifierConstructorParams {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        expected_root: overrides
            .expected_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length,
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(0),
        proof_bytes: overrides
            .proof_bytes
            .unwrap_or_else(|| total_byte_length.to_le_bytes().to_vec()),
        leading_leaf_prefix_bytes: overrides.leading_leaf_prefix_bytes.unwrap_or_default(),
        trailing_leaf_suffix_bytes: overrides.trailing_leaf_suffix_bytes.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_chunk`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifiedChunkOverrides {
    /// Optional replacement `verified_bytes`.
    pub verified_bytes: Option<Vec<u8>>,
    /// Optional replacement `verified_leaf_count`.
    pub verified_leaf_count: Option<u32>,
}

/// Builds [`CtMerkleVerifiedChunk`].
#[must_use]
pub fn build_ct_merkle_verified_chunk(
    overrides: CtMerkleVerifiedChunkOverrides,
) -> CtMerkleVerifiedChunk {
    CtMerkleVerifiedChunk {
        verified_bytes: overrides.verified_bytes.unwrap_or_default(),
        verified_leaf_count: overrides.verified_leaf_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_slice_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifiedSliceSummaryOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
    /// Optional replacement `first_leaf_index`.
    pub first_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub final_leaf_byte_length: Option<u32>,
}

/// Builds [`CtMerkleVerifiedSliceSummary`].
#[must_use]
pub fn build_ct_merkle_verified_slice_summary(
    overrides: CtMerkleVerifiedSliceSummaryOverrides,
) -> CtMerkleVerifiedSliceSummary {
    CtMerkleVerifiedSliceSummary {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(0),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(0),
        first_leaf_index: overrides.first_leaf_index.unwrap_or(0),
        spanned_leaf_count: overrides.spanned_leaf_count.unwrap_or(1),
        final_leaf_byte_length: overrides.final_leaf_byte_length.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_ct_merkle_finalized_slice_verification`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleFinalizedSliceVerificationOverrides {
    /// Optional replacement `trailing_verified_bytes`.
    pub trailing_verified_bytes: Option<Vec<u8>>,
    /// Optional replacement `summary`.
    pub summary: Option<CtMerkleVerifiedSliceSummary>,
}

/// Builds [`CtMerkleFinalizedSliceVerification`].
#[must_use]
pub fn build_ct_merkle_finalized_slice_verification(
    overrides: CtMerkleFinalizedSliceVerificationOverrides,
) -> CtMerkleFinalizedSliceVerification {
    CtMerkleFinalizedSliceVerification {
        trailing_verified_bytes: overrides.trailing_verified_bytes.unwrap_or_default(),
        summary: overrides
            .summary
            .unwrap_or_else(|| build_ct_merkle_verified_slice_summary(Default::default())),
    }
}

/// Optional field overrides for [`build_ct_merkle_extracted_slice`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleExtractedSliceOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
    /// Optional replacement `first_leaf_index`.
    pub first_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub final_leaf_byte_length: Option<u32>,
    /// Optional replacement `proof_bytes`.
    pub proof_bytes: Option<Vec<u8>>,
    /// Optional replacement `slice_bytes`.
    pub slice_bytes: Option<Vec<u8>>,
    /// Optional replacement `leading_leaf_prefix_bytes`.
    pub leading_leaf_prefix_bytes: Option<Vec<u8>>,
    /// Optional replacement `trailing_leaf_suffix_bytes`.
    pub trailing_leaf_suffix_bytes: Option<Vec<u8>>,
}

/// Builds [`CtMerkleExtractedSlice`].
#[must_use]
pub fn build_ct_merkle_extracted_slice(
    overrides: CtMerkleExtractedSliceOverrides,
) -> CtMerkleExtractedSlice {
    let total_byte_length = overrides.total_byte_length.unwrap_or(0);
    CtMerkleExtractedSlice {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length,
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(0),
        first_leaf_index: overrides.first_leaf_index.unwrap_or(0),
        spanned_leaf_count: overrides.spanned_leaf_count.unwrap_or(1),
        final_leaf_byte_length: overrides.final_leaf_byte_length.unwrap_or(0),
        proof_bytes: overrides
            .proof_bytes
            .unwrap_or_else(|| total_byte_length.to_le_bytes().to_vec()),
        slice_bytes: overrides.slice_bytes.unwrap_or_default(),
        leading_leaf_prefix_bytes: overrides.leading_leaf_prefix_bytes.unwrap_or_default(),
        trailing_leaf_suffix_bytes: overrides.trailing_leaf_suffix_bytes.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_slice_result`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifiedSliceResultOverrides {
    /// Optional replacement `verified_slice_bytes`.
    pub verified_slice_bytes: Option<Vec<u8>>,
    /// Optional replacement `summary`.
    pub summary: Option<CtMerkleVerifiedSliceSummary>,
}

/// Builds [`CtMerkleVerifiedSliceResult`].
#[must_use]
pub fn build_ct_merkle_verified_slice_result(
    overrides: CtMerkleVerifiedSliceResultOverrides,
) -> CtMerkleVerifiedSliceResult {
    CtMerkleVerifiedSliceResult {
        verified_slice_bytes: overrides.verified_slice_bytes.unwrap_or_default(),
        summary: overrides
            .summary
            .unwrap_or_else(|| build_ct_merkle_verified_slice_summary(Default::default())),
    }
}

/// Optional field overrides for [`build_ct_merkle_inclusion_proof`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleInclusionProofOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
    /// Optional replacement `leaf_bytes`.
    pub leaf_bytes: Option<Vec<u8>>,
    /// Optional replacement `inclusion_path_bytes`.
    pub inclusion_path_bytes: Option<Vec<u8>>,
}

/// Builds [`CtMerkleInclusionProof`].
#[must_use]
pub fn build_ct_merkle_inclusion_proof(
    overrides: CtMerkleInclusionProofOverrides,
) -> CtMerkleInclusionProof {
    let total_byte_length = overrides.total_byte_length.unwrap_or(0);
    CtMerkleInclusionProof {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length,
        leaf_index: overrides.leaf_index.unwrap_or(0),
        leaf_bytes: overrides.leaf_bytes.unwrap_or_default(),
        inclusion_path_bytes: overrides
            .inclusion_path_bytes
            .unwrap_or_else(|| total_byte_length.to_le_bytes().to_vec()),
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_inclusion_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifiedInclusionSummaryOverrides {
    /// Optional replacement `root`.
    pub root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
    /// Optional replacement `verified_leaf_bytes`.
    pub verified_leaf_bytes: Option<u32>,
    /// Optional replacement `verified_path_bytes`.
    pub verified_path_bytes: Option<usize>,
}

/// Builds [`CtMerkleVerifiedInclusionSummary`].
#[must_use]
pub fn build_ct_merkle_verified_inclusion_summary(
    overrides: CtMerkleVerifiedInclusionSummaryOverrides,
) -> CtMerkleVerifiedInclusionSummary {
    CtMerkleVerifiedInclusionSummary {
        root: overrides
            .root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(0),
        leaf_index: overrides.leaf_index.unwrap_or(0),
        verified_leaf_bytes: overrides.verified_leaf_bytes.unwrap_or(0),
        verified_path_bytes: overrides
            .verified_path_bytes
            .unwrap_or(CT_MERKLE_HEADER_BYTES),
    }
}

/// Optional field overrides for [`build_ct_merkle_commit_stream_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleCommitStreamPayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `declared_total_bytes`.
    pub declared_total_bytes: Option<Option<u64>>,
}

/// Builds [`CtMerkleCommitStreamPayload`] over handed `(verification_secret, chunks)`.
#[must_use]
pub fn build_ct_merkle_commit_stream_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    chunks: &'a [&'a [u8]],
    overrides: CtMerkleCommitStreamPayloadOverrides,
) -> CtMerkleCommitStreamPayload<'a> {
    CtMerkleCommitStreamPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        declared_total_bytes: overrides.declared_total_bytes.unwrap_or(None),
        chunks,
    }
}

/// Optional field overrides for [`build_ct_merkle_build_outboard_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleBuildOutboardPayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `declared_total_bytes`.
    pub declared_total_bytes: Option<u64>,
    /// Optional replacement `max_outboard_bytes`.
    pub max_outboard_bytes: Option<usize>,
}

/// Builds [`CtMerkleBuildOutboardPayload`] over handed `(verification_secret, chunks)`.
#[must_use]
pub fn build_ct_merkle_build_outboard_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    chunks: &'a [&'a [u8]],
    overrides: CtMerkleBuildOutboardPayloadOverrides,
) -> CtMerkleBuildOutboardPayload<'a> {
    CtMerkleBuildOutboardPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        declared_total_bytes: overrides
            .declared_total_bytes
            .unwrap_or_else(|| sum_chunk_lengths(chunks)),
        max_outboard_bytes: overrides
            .max_outboard_bytes
            .unwrap_or(CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES),
        chunks,
    }
}

/// Optional field overrides for [`build_ct_merkle_verify_empty_root_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifyEmptyRootPayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `candidate_root`.
    pub candidate_root: Option<CtMerkleRoot64>,
}

/// Builds [`CtMerkleVerifyEmptyRootPayload`] over handed `verification_secret`.
#[must_use]
pub fn build_ct_merkle_verify_empty_root_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    overrides: CtMerkleVerifyEmptyRootPayloadOverrides,
) -> CtMerkleVerifyEmptyRootPayload<'a> {
    CtMerkleVerifyEmptyRootPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        candidate_root: overrides
            .candidate_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
    }
}

/// Optional field overrides for [`build_ct_merkle_extract_slice_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleExtractSlicePayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `expected_root`.
    pub expected_root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
    /// Optional replacement `max_outboard_bytes`.
    pub max_outboard_bytes: Option<usize>,
}

/// Builds [`CtMerkleExtractSlicePayload`] over handed `(verification_secret, object_bytes,
/// outboard_bytes)`.
#[must_use]
pub fn build_ct_merkle_extract_slice_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    overrides: CtMerkleExtractSlicePayloadOverrides,
) -> CtMerkleExtractSlicePayload<'a> {
    let default_total = u64::try_from(object_bytes.len()).unwrap_or(0);
    let default_slice_len = u32::try_from(object_bytes.len()).unwrap_or(0);
    CtMerkleExtractSlicePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        expected_root: overrides
            .expected_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(default_total),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(default_slice_len),
        max_outboard_bytes: overrides
            .max_outboard_bytes
            .unwrap_or(CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES),
        object_bytes,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_verify_slice_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifySlicePayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `expected_root`.
    pub expected_root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
}

/// Builds [`CtMerkleVerifySlicePayload`] over handed `(verification_secret, proof_bytes,
/// leading_leaf_prefix_bytes, trailing_leaf_suffix_bytes, slice_chunks)`.
#[must_use]
pub fn build_ct_merkle_verify_slice_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    proof_bytes: &'a [u8],
    leading_leaf_prefix_bytes: &'a [u8],
    trailing_leaf_suffix_bytes: &'a [u8],
    slice_chunks: &'a [&'a [u8]],
    overrides: CtMerkleVerifySlicePayloadOverrides,
) -> CtMerkleVerifySlicePayload<'a> {
    let default_slice_u64 = sum_chunk_lengths(slice_chunks);
    let default_slice_u32 = u32::try_from(default_slice_u64).unwrap_or(u32::MAX);
    CtMerkleVerifySlicePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        expected_root: overrides
            .expected_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(default_slice_u64),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(default_slice_u32),
        proof_bytes,
        leading_leaf_prefix_bytes,
        trailing_leaf_suffix_bytes,
        slice_chunks,
    }
}

/// Optional field overrides for [`build_ct_merkle_extract_inclusion_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleExtractInclusionPayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `expected_root`.
    pub expected_root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
    /// Optional replacement `max_outboard_bytes`.
    pub max_outboard_bytes: Option<usize>,
}

/// Builds [`CtMerkleExtractInclusionPayload`] over handed `(verification_secret, object_bytes,
/// outboard_bytes)`.
#[must_use]
pub fn build_ct_merkle_extract_inclusion_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    overrides: CtMerkleExtractInclusionPayloadOverrides,
) -> CtMerkleExtractInclusionPayload<'a> {
    let default_total = u64::try_from(object_bytes.len()).unwrap_or(0);
    CtMerkleExtractInclusionPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        expected_root: overrides
            .expected_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(default_total),
        leaf_index: overrides.leaf_index.unwrap_or(0),
        max_outboard_bytes: overrides
            .max_outboard_bytes
            .unwrap_or(CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES),
        object_bytes,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_verify_inclusion_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleVerifyInclusionPayloadOverrides {
    /// Optional replacement [`CtMerkleCompressionMode`].
    pub compression_mode: Option<CtMerkleCompressionMode>,
    /// Optional replacement `expected_root`.
    pub expected_root: Option<CtMerkleRoot64>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
}

/// Builds [`CtMerkleVerifyInclusionPayload`] over handed `(verification_secret, leaf_bytes,
/// inclusion_path_bytes)`.
#[must_use]
pub fn build_ct_merkle_verify_inclusion_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    leaf_bytes: &'a [u8],
    inclusion_path_bytes: &'a [u8],
    overrides: CtMerkleVerifyInclusionPayloadOverrides,
) -> CtMerkleVerifyInclusionPayload<'a> {
    let default_total = u64::try_from(leaf_bytes.len()).unwrap_or(0);
    CtMerkleVerifyInclusionPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| mode_for_secret(verification_secret)),
        verification_secret,
        expected_root: overrides
            .expected_root
            .unwrap_or_else(CtMerkleRoot64::canonical_unkeyed_empty_root),
        total_byte_length: overrides.total_byte_length.unwrap_or(default_total),
        leaf_index: overrides.leaf_index.unwrap_or(0),
        leaf_bytes,
        inclusion_path_bytes,
    }
}

/// Empty overrides for [`build_execute_ct_merkle_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecuteCtMerkleDepsOverrides;

/// Builds [`ExecuteCtMerkleDeps`].
#[must_use]
pub fn build_execute_ct_merkle_deps(
    _overrides: ExecuteCtMerkleDepsOverrides,
) -> ExecuteCtMerkleDeps {
    ExecuteCtMerkleDeps
}

/// Empty overrides for [`build_execute_ct_merkle_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecuteCtMerkleParamsOverrides;

/// Builds [`ExecuteCtMerkleParams`].
#[must_use]
pub fn build_execute_ct_merkle_params(
    _overrides: ExecuteCtMerkleParamsOverrides,
) -> ExecuteCtMerkleParams {
    ExecuteCtMerkleParams
}

/// Standalone function mock conforming to [`super::interface_ops::ExecuteCtMerkleFn`].
pub fn mock_execute_ct_merkle(
    _deps: &ExecuteCtMerkleDeps,
    _params: ExecuteCtMerkleParams,
    payload: ExecuteCtMerklePayload<'_>,
) -> ExecuteCtMerkleReturn {
    let out = match payload {
        ExecuteCtMerklePayload::CommitStream(_) => ExecuteCtMerkleSuccessReturn::CommittedStream(
            build_ct_merkle_finalized_commitment(Default::default()),
        ),
        ExecuteCtMerklePayload::BuildOutboard(_) => ExecuteCtMerkleSuccessReturn::BuiltOutboard(
            build_ct_merkle_built_outboard(Default::default()),
        ),
        ExecuteCtMerklePayload::VerifyEmptyRoot(_) => {
            ExecuteCtMerkleSuccessReturn::VerifiedEmptyRoot
        }
        ExecuteCtMerklePayload::ExtractSlice(_) => ExecuteCtMerkleSuccessReturn::ExtractedSlice(
            build_ct_merkle_extracted_slice(Default::default()),
        ),
        ExecuteCtMerklePayload::VerifySlice(_) => ExecuteCtMerkleSuccessReturn::VerifiedSlice(
            build_ct_merkle_verified_slice_result(Default::default()),
        ),
        ExecuteCtMerklePayload::ExtractInclusion(_) => {
            ExecuteCtMerkleSuccessReturn::ExtractedInclusion(build_ct_merkle_inclusion_proof(
                Default::default(),
            ))
        }
        ExecuteCtMerklePayload::VerifyInclusion(_) => {
            ExecuteCtMerkleSuccessReturn::VerifiedInclusion(
                build_ct_merkle_verified_inclusion_summary(Default::default()),
            )
        }
    };
    Ok(out)
}
