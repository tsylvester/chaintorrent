//! Zero-reassembly streaming verified-slice authentication (`VerifySlice`) over pre-order Bao proofs and
//! boundary-leaf witnesses for [`super`].

use protocol_products::merkle_commitment::{
    LeafGeometryParams, MerkleRootNarrowing, SliceGeometryParams,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_COMMITMENT_SCHEME_ID,
    CT_MERKLE_MAX_SLICE_PROOF_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CT_MERKLE_PARENT_NODE_BYTES, CtMerkleDeclarationError,
};
use crate::error::CtMerkleError;

use super::crypto::{
    OUTBOARD_HEADER_BYTES, TreeHasher, admit_compression_secret, left_subtree_leaves,
    read_outboard_header,
};
use super::interface::{
    CtMerkleCheckReturn, CtMerkleVerifiedSliceSummary, CtMerkleVerifySlicePayload,
    ExecuteCtMerkleTreeEngineReturn, ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::slice_ops::compute_slice_leaf_geometry;

/// Zero-copy cursor streaming leaf payloads directly across `(leading_prefix, slice_bytes, trailing_suffix)`.
struct LeafSegmentStream<'a> {
    segments: [&'a [u8]; 3],
    segment_index: usize,
    offset_in_segment: usize,
}

impl<'a> LeafSegmentStream<'a> {
    const fn new(
        leading_prefix: &'a [u8],
        slice_bytes: &'a [u8],
        trailing_suffix: &'a [u8],
    ) -> Self {
        Self {
            segments: [leading_prefix, slice_bytes, trailing_suffix],
            segment_index: 0,
            offset_in_segment: 0,
        }
    }

    fn next_leaf_segments(&mut self, leaf_len: usize) -> Option<[&'a [u8]; 3]> {
        let mut out: [&'a [u8]; 3] = [b"", b"", b""];
        let mut out_idx: usize = 0;
        let mut remaining = leaf_len;
        while remaining > 0 {
            let segment = *self.segments.get(self.segment_index)?;
            let available = segment.len().checked_sub(self.offset_in_segment)?;
            if available == 0 {
                self.segment_index = self.segment_index.checked_add(1)?;
                self.offset_in_segment = 0;
                continue;
            }
            let take = remaining.min(available);
            let next_offset = self.offset_in_segment.checked_add(take)?;
            let chunk = segment.get(self.offset_in_segment..next_offset)?;
            let slot = out.get_mut(out_idx)?;
            *slot = chunk;
            out_idx = out_idx.checked_add(1)?;
            self.offset_in_segment = next_offset;
            remaining = remaining.checked_sub(take)?;
            if self.offset_in_segment == segment.len() {
                self.segment_index = self.segment_index.checked_add(1)?;
                self.offset_in_segment = 0;
            }
        }
        Some(out)
    }

    fn is_exhausted(&self) -> bool {
        let mut idx = self.segment_index;
        let mut offset = self.offset_in_segment;
        while let Some(seg) = self.segments.get(idx) {
            if offset < seg.len() {
                return false;
            }
            let Some(next) = idx.checked_add(1) else {
                return false;
            };
            idx = next;
            offset = 0;
        }
        true
    }
}

struct VerifySliceCtx<'a> {
    hasher: &'a TreeHasher,
    proof_bytes: &'a [u8],
    total_byte_length: u64,
    slice_start: u64,
    slice_byte_length: u32,
    first_leaf_index: u64,
    last_leaf_index: u64,
}

impl VerifySliceCtx<'_> {
    const fn auth_error(&self) -> CtMerkleError {
        CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: self.total_byte_length,
            slice_start: self.slice_start,
            slice_byte_length: self.slice_byte_length,
        }
    }
}

struct VerifySliceNode {
    first_leaf: u64,
    sub_leaves: u64,
    is_root: bool,
}

struct VerifySliceCursor<'a> {
    proof_cursor: usize,
    stream: LeafSegmentStream<'a>,
}

fn verify_slice_subtree(
    ctx: &VerifySliceCtx<'_>,
    node: VerifySliceNode,
    expected_cv: &[u8],
    cursor: &mut VerifySliceCursor<'_>,
) -> CtMerkleCheckReturn {
    if node.sub_leaves <= 1 {
        let Some(leaf_len_u32) =
            CT_MERKLE_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: ctx.total_byte_length,
                leaf_index: node.first_leaf,
            })
        else {
            return Err(ctx.auth_error());
        };
        let Ok(leaf_len) = usize::try_from(leaf_len_u32) else {
            return Err(ctx.auth_error());
        };
        let Some(segments) = cursor.stream.next_leaf_segments(leaf_len) else {
            return Err(ctx.auth_error());
        };
        let leaf_cv = ctx.hasher.hash_leaf_segments(
            node.first_leaf,
            node.is_root,
            ctx.total_byte_length,
            leaf_len_u32,
            segments,
        );
        if !bool::from(leaf_cv.ct_eq(expected_cv)) {
            return Err(ctx.auth_error());
        }
        return Ok(());
    }

    let Some(node_end) = cursor.proof_cursor.checked_add(CT_MERKLE_PARENT_NODE_BYTES) else {
        return Err(ctx.auth_error());
    };
    let Some(parent_bytes) = ctx.proof_bytes.get(cursor.proof_cursor..node_end) else {
        return Err(ctx.auth_error());
    };
    cursor.proof_cursor = node_end;
    let Some(left_cv) = parent_bytes.get(..CT_MERKLE_CHAINING_VALUE_BYTES) else {
        return Err(ctx.auth_error());
    };
    let Some(right_cv) =
        parent_bytes.get(CT_MERKLE_CHAINING_VALUE_BYTES..CT_MERKLE_PARENT_NODE_BYTES)
    else {
        return Err(ctx.auth_error());
    };

    let parent_cv = ctx
        .hasher
        .hash_parent(node.is_root, ctx.total_byte_length, left_cv, right_cv);
    if !bool::from(parent_cv.ct_eq(expected_cv)) {
        return Err(ctx.auth_error());
    }

    let Some(left_leaves) = left_subtree_leaves(node.sub_leaves) else {
        return Err(ctx.auth_error());
    };
    let Some(right_leaves) = node.sub_leaves.checked_sub(left_leaves) else {
        return Err(ctx.auth_error());
    };
    let Some(split_leaf) = node.first_leaf.checked_add(left_leaves) else {
        return Err(ctx.auth_error());
    };
    if ctx.first_leaf_index < split_leaf {
        verify_slice_subtree(
            ctx,
            VerifySliceNode {
                first_leaf: node.first_leaf,
                sub_leaves: left_leaves,
                is_root: false,
            },
            left_cv,
            cursor,
        )?;
    }
    if ctx.last_leaf_index >= split_leaf {
        verify_slice_subtree(
            ctx,
            VerifySliceNode {
                first_leaf: split_leaf,
                sub_leaves: right_leaves,
                is_root: false,
            },
            right_cv,
            cursor,
        )?;
    }
    Ok(())
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::VerifySlice`].
pub(super) fn execute_verify_slice(
    payload: CtMerkleVerifySlicePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let admitted_secret =
        admit_compression_secret(payload.compression_mode, payload.verification_secret)?;

    let view = payload.slice_view;
    if view.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID {
        return Err(CtMerkleError::Declaration(
            CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                actual: view.scheme_id,
            },
        ));
    }
    let candidate_root = match view.root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(other_root) => {
            return Err(CtMerkleError::Declaration(
                CtMerkleDeclarationError::CommitmentSchemeMismatch {
                    expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                    actual: other_root.scheme_id(),
                },
            ));
        }
    };
    if view.total_byte_length != payload.expected_total_bytes {
        return Err(CtMerkleError::SliceMetadataMismatch {
            expected_total_bytes: payload.expected_total_bytes,
            candidate_total_bytes: view.total_byte_length,
        });
    }

    let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).unwrap_or(u32::MAX);
    let expected_slice_len_usize =
        usize::try_from(payload.expected_slice_byte_length).unwrap_or(usize::MAX);
    if expected_slice_len_usize > CT_MERKLE_MAX_VERIFIED_SLICE_BYTES {
        return Err(CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: max_slice_u32,
            actual_slice_bytes: expected_slice_len_usize,
        });
    }
    if view.slice_bytes.len() > CT_MERKLE_MAX_VERIFIED_SLICE_BYTES {
        return Err(CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: max_slice_u32,
            actual_slice_bytes: view.slice_bytes.len(),
        });
    }

    let Some(expected_slice_end) = payload
        .expected_slice_start
        .checked_add(u64::from(payload.expected_slice_byte_length))
    else {
        return Err(CtMerkleError::SliceRangeOverflow {
            slice_start: payload.expected_slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    };
    let Some(candidate_slice_end) = view
        .slice_start
        .checked_add(u64::from(payload.expected_slice_byte_length))
    else {
        return Err(CtMerkleError::SliceRangeOverflow {
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    };

    if view.slice_bytes.len() != expected_slice_len_usize {
        return Err(CtMerkleError::CandidateSliceLengthMismatch {
            expected_slice_bytes: payload.expected_slice_byte_length,
            actual_slice_bytes: view.slice_bytes.len(),
        });
    }
    if payload.expected_total_bytes > 0 && payload.expected_slice_byte_length == 0 {
        return Err(CtMerkleError::EmptySliceOnNonEmptyObject {
            total_byte_length: payload.expected_total_bytes,
            slice_start: payload.expected_slice_start,
        });
    }
    if (payload.expected_total_bytes == 0
        && (payload.expected_slice_start != 0 || payload.expected_slice_byte_length != 0))
        || expected_slice_end > payload.expected_total_bytes
    {
        return Err(CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: payload.expected_total_bytes,
            slice_start: payload.expected_slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    }
    if (payload.expected_total_bytes == 0
        && (view.slice_start != 0 || payload.expected_slice_byte_length != 0))
        || candidate_slice_end > payload.expected_total_bytes
    {
        return Err(CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    }

    let Some(geom) = compute_slice_leaf_geometry(
        payload.expected_total_bytes,
        view.slice_start,
        payload.expected_slice_byte_length,
    ) else {
        return Err(CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    };
    if view.first_leaf_index != geom.first_leaf_index
        || view.spanned_leaf_count != geom.spanned_leaf_count
        || view.final_leaf_byte_length != geom.final_leaf_byte_length
    {
        return Err(CtMerkleError::SliceLeafGeometryMismatch {
            expected_first_leaf_index: geom.first_leaf_index,
            actual_first_leaf_index: view.first_leaf_index,
            expected_spanned_leaves: geom.spanned_leaf_count,
            actual_spanned_leaves: view.spanned_leaf_count,
            expected_final_leaf_bytes: geom.final_leaf_byte_length,
            actual_final_leaf_bytes: view.final_leaf_byte_length,
        });
    }
    if view.leading_leaf_prefix_bytes.len() != geom.expected_leading_prefix_bytes
        || view.trailing_leaf_suffix_bytes.len() != geom.expected_trailing_suffix_bytes
    {
        return Err(CtMerkleError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes: geom.expected_leading_prefix_bytes,
            actual_leading_prefix_bytes: view.leading_leaf_prefix_bytes.len(),
            expected_trailing_suffix_bytes: geom.expected_trailing_suffix_bytes,
            actual_trailing_suffix_bytes: view.trailing_leaf_suffix_bytes.len(),
        });
    }

    let Some(expected_proof_bytes) = CT_MERKLE_COMMITMENT_SCHEME_ID
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length: payload.expected_total_bytes,
            first_leaf_index: geom.first_leaf_index,
            last_leaf_index: geom.last_leaf_index,
        })
    else {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
            expected_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
            actual_proof_bytes: view.proof_bytes.len(),
        });
    };
    if view.proof_bytes.len() != expected_proof_bytes {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
            expected_proof_bytes,
            actual_proof_bytes: view.proof_bytes.len(),
        });
    }
    let Some(header_total_bytes) = read_outboard_header(&view.proof_bytes) else {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
            expected_proof_bytes,
            actual_proof_bytes: view.proof_bytes.len(),
        });
    };
    if header_total_bytes != payload.expected_total_bytes {
        return Err(CtMerkleError::SliceMetadataMismatch {
            expected_total_bytes: payload.expected_total_bytes,
            candidate_total_bytes: header_total_bytes,
        });
    }

    if !bool::from(
        candidate_root
            .as_bytes()
            .ct_eq(payload.expected_root.as_bytes()),
    ) || view.slice_start != payload.expected_slice_start
    {
        return Err(CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: payload.expected_total_bytes,
            slice_start: view.slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
        });
    }

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(payload.expected_total_bytes);
    let ctx = VerifySliceCtx {
        hasher: &hasher,
        proof_bytes: &view.proof_bytes,
        total_byte_length: payload.expected_total_bytes,
        slice_start: view.slice_start,
        slice_byte_length: payload.expected_slice_byte_length,
        first_leaf_index: geom.first_leaf_index,
        last_leaf_index: geom.last_leaf_index,
    };
    let mut cursor = VerifySliceCursor {
        proof_cursor: OUTBOARD_HEADER_BYTES,
        stream: LeafSegmentStream::new(
            &view.leading_leaf_prefix_bytes,
            &view.slice_bytes,
            &view.trailing_leaf_suffix_bytes,
        ),
    };
    verify_slice_subtree(
        &ctx,
        VerifySliceNode {
            first_leaf: 0,
            sub_leaves: total_leaf_count,
            is_root: true,
        },
        payload.expected_root.as_bytes(),
        &mut cursor,
    )?;
    if cursor.proof_cursor != view.proof_bytes.len() || !cursor.stream.is_exhausted() {
        return Err(ctx.auth_error());
    }

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
        CtMerkleVerifiedSliceSummary {
            root: payload.expected_root,
            total_byte_length: payload.expected_total_bytes,
            slice_start: payload.expected_slice_start,
            slice_byte_length: payload.expected_slice_byte_length,
            first_leaf_index: geom.first_leaf_index,
            spanned_leaf_count: geom.spanned_leaf_count,
            final_leaf_byte_length: geom.final_leaf_byte_length,
        },
    ))
}
