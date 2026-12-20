//! Streaming verified-slice extraction (`ExtractSlice`) and shared slice leaf-geometry helpers for [`super`].

use protocol_products::merkle_commitment::{LeafGeometryParams, SliceGeometryParams};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES,
    CT_MERKLE_MAX_SLICE_PROOF_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
};
use crate::error::CtMerkleError;

use super::crypto::{
    TreeHasher, admit_compression_secret, compute_unbounded_outboard_bytes, leaf_slice_from_object,
    left_subtree_leaves, read_outboard_header, read_parent_node,
};
use super::interface::{
    CtMerkleCheckReturn, CtMerkleExtractSlicePayload, CtMerkleExtractedSlice,
    ExecuteCtMerkleTreeEngineReturn, ExecuteCtMerkleTreeEngineSuccessReturn,
};

pub(super) struct SliceLeafGeometry {
    pub(super) first_leaf_index: u64,
    pub(super) last_leaf_index: u64,
    pub(super) spanned_leaf_count: u32,
    pub(super) final_leaf_byte_length: u32,
    pub(super) expected_leading_prefix_bytes: usize,
    pub(super) expected_trailing_suffix_bytes: usize,
}

pub(super) fn compute_slice_leaf_geometry(
    total_byte_length: u64,
    slice_start: u64,
    slice_byte_length: u32,
) -> Option<SliceLeafGeometry> {
    if total_byte_length == 0 {
        return Some(SliceLeafGeometry {
            first_leaf_index: 0,
            last_leaf_index: 0,
            spanned_leaf_count: 1,
            final_leaf_byte_length: 0,
            expected_leading_prefix_bytes: 0,
            expected_trailing_suffix_bytes: 0,
        });
    }
    let leaf_bytes_u64 = u64::try_from(CT_MERKLE_LEAF_BYTES).ok()?;
    let slice_end = slice_start.checked_add(u64::from(slice_byte_length))?;
    let last_byte = slice_end.checked_sub(1)?;
    let first_leaf_index = slice_start.checked_div(leaf_bytes_u64)?;
    let last_leaf_index = last_byte.checked_div(leaf_bytes_u64)?;
    let span_u64 = last_leaf_index
        .checked_sub(first_leaf_index)?
        .checked_add(1)?;
    let spanned_leaf_count = u32::try_from(span_u64).ok()?;
    let final_leaf_byte_length =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index: last_leaf_index,
        })?;
    let first_leaf_start = first_leaf_index.checked_mul(leaf_bytes_u64)?;
    let leading_u64 = slice_start.checked_sub(first_leaf_start)?;
    let last_leaf_end = last_leaf_index
        .checked_mul(leaf_bytes_u64)?
        .checked_add(u64::from(final_leaf_byte_length))?;
    let trailing_u64 = last_leaf_end.checked_sub(slice_end)?;
    Some(SliceLeafGeometry {
        first_leaf_index,
        last_leaf_index,
        spanned_leaf_count,
        final_leaf_byte_length,
        expected_leading_prefix_bytes: usize::try_from(leading_u64).ok()?,
        expected_trailing_suffix_bytes: usize::try_from(trailing_u64).ok()?,
    })
}

struct ExtractSliceCtx<'a> {
    hasher: &'a TreeHasher,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    total_byte_length: u64,
    total_parent_nodes: u64,
    first_leaf_index: u64,
    last_leaf_index: u64,
}

struct SubtreeSpan {
    first_leaf: u64,
    sub_leaves: u64,
    parent_slot: u64,
    owning_parent_slot: Option<u64>,
    is_root: bool,
}

fn extract_subtree_proof(
    ctx: &ExtractSliceCtx<'_>,
    span: SubtreeSpan,
    expected_cv: &[u8],
    proof_bytes: &mut Vec<u8>,
) -> CtMerkleCheckReturn {
    if span.sub_leaves <= 1 {
        let Some(leaf_slice) =
            leaf_slice_from_object(ctx.object_bytes, ctx.total_byte_length, span.first_leaf)
        else {
            return Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: ctx.total_byte_length,
            });
        };
        let Some(leaf_cv) = ctx.hasher.hash_leaf(
            span.first_leaf,
            span.is_root,
            ctx.total_byte_length,
            leaf_slice,
        ) else {
            return Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: ctx.total_byte_length,
            });
        };
        if !bool::from(leaf_cv.ct_eq(expected_cv)) {
            return if span.is_root {
                Err(CtMerkleError::OutboardRootMismatch {
                    total_byte_length: ctx.total_byte_length,
                })
            } else {
                Err(CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: span.owning_parent_slot.unwrap_or(0),
                    total_parent_nodes: ctx.total_parent_nodes,
                })
            };
        }
        return Ok(());
    }

    let Some(parent_node) = read_parent_node(ctx.outboard_bytes, span.parent_slot) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: span.parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let parent_cv = ctx.hasher.hash_parent(
        span.is_root,
        ctx.total_byte_length,
        parent_node.left_cv,
        parent_node.right_cv,
    );
    if !bool::from(parent_cv.ct_eq(expected_cv)) {
        return if span.is_root {
            Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: ctx.total_byte_length,
            })
        } else {
            Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: span.parent_slot,
                total_parent_nodes: ctx.total_parent_nodes,
            })
        };
    }

    proof_bytes.extend_from_slice(parent_node.node_bytes);

    let Some(left_leaves) = left_subtree_leaves(span.sub_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: span.parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(right_leaves) = span.sub_leaves.checked_sub(left_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: span.parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(split_leaf) = span.first_leaf.checked_add(left_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: span.parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    if ctx.first_leaf_index < split_leaf {
        let Some(left_slot) = span.parent_slot.checked_add(1) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: span.parent_slot,
                total_parent_nodes: ctx.total_parent_nodes,
            });
        };
        extract_subtree_proof(
            ctx,
            SubtreeSpan {
                first_leaf: span.first_leaf,
                sub_leaves: left_leaves,
                parent_slot: left_slot,
                owning_parent_slot: Some(span.parent_slot),
                is_root: false,
            },
            parent_node.left_cv,
            proof_bytes,
        )?;
    }
    if ctx.last_leaf_index >= split_leaf {
        let Some(right_slot) = span.parent_slot.checked_add(left_leaves) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: span.parent_slot,
                total_parent_nodes: ctx.total_parent_nodes,
            });
        };
        extract_subtree_proof(
            ctx,
            SubtreeSpan {
                first_leaf: split_leaf,
                sub_leaves: right_leaves,
                parent_slot: right_slot,
                owning_parent_slot: Some(span.parent_slot),
                is_root: false,
            },
            parent_node.right_cv,
            proof_bytes,
        )?;
    }
    Ok(())
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::ExtractSlice`].
pub(super) fn execute_extract_slice(
    payload: CtMerkleExtractSlicePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let admitted_secret =
        admit_compression_secret(payload.compression_mode, payload.verification_secret)?;

    if payload.outboard_bytes.len() > CT_MERKLE_MAX_OUTBOARD_BYTES {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    }
    let Some(expected_outboard_bytes) =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_outboard_byte_length(payload.total_byte_length)
    else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: compute_unbounded_outboard_bytes(payload.total_byte_length),
        });
    };
    let actual_object_bytes = u64::try_from(payload.object_bytes.len()).unwrap_or(u64::MAX);
    if actual_object_bytes != payload.total_byte_length {
        return Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: payload.total_byte_length,
            actual_object_bytes,
        });
    }
    if payload.outboard_bytes.len() != expected_outboard_bytes {
        return Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: payload.total_byte_length,
            expected_outboard_bytes,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    }
    let Some(header_total_bytes) = read_outboard_header(payload.outboard_bytes) else {
        return Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: payload.total_byte_length,
            expected_outboard_bytes,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    };
    if header_total_bytes != payload.total_byte_length {
        return Err(CtMerkleError::SliceMetadataMismatch {
            expected_total_bytes: payload.total_byte_length,
            candidate_total_bytes: header_total_bytes,
        });
    }

    let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).unwrap_or(u32::MAX);
    let slice_len_usize = usize::try_from(payload.slice_byte_length).unwrap_or(usize::MAX);
    if slice_len_usize > CT_MERKLE_MAX_VERIFIED_SLICE_BYTES {
        return Err(CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: max_slice_u32,
            actual_slice_bytes: slice_len_usize,
        });
    }
    let Some(slice_end) = payload
        .slice_start
        .checked_add(u64::from(payload.slice_byte_length))
    else {
        return Err(CtMerkleError::SliceRangeOverflow {
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
        });
    };
    if payload.total_byte_length > 0 && payload.slice_byte_length == 0 {
        return Err(CtMerkleError::EmptySliceOnNonEmptyObject {
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
        });
    }
    if (payload.total_byte_length == 0
        && (payload.slice_start != 0 || payload.slice_byte_length != 0))
        || slice_end > payload.total_byte_length
    {
        return Err(CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
        });
    }

    let Some(geom) = compute_slice_leaf_geometry(
        payload.total_byte_length,
        payload.slice_start,
        payload.slice_byte_length,
    ) else {
        return Err(CtMerkleError::SliceOutOfObjectBounds {
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
        });
    };
    let Some(expected_proof_bytes) = CT_MERKLE_COMMITMENT_SCHEME_ID
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length: payload.total_byte_length,
            first_leaf_index: geom.first_leaf_index,
            last_leaf_index: geom.last_leaf_index,
        })
    else {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
            expected_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
            actual_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
        });
    };

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(payload.total_byte_length);
    let Some(total_parent_nodes) = total_leaf_count.checked_sub(1) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: payload.total_byte_length,
        });
    };
    let mut proof_bytes = Vec::with_capacity(expected_proof_bytes);
    proof_bytes.extend_from_slice(&payload.total_byte_length.to_le_bytes());

    let ctx = ExtractSliceCtx {
        hasher: &hasher,
        object_bytes: payload.object_bytes,
        outboard_bytes: payload.outboard_bytes,
        total_byte_length: payload.total_byte_length,
        total_parent_nodes,
        first_leaf_index: geom.first_leaf_index,
        last_leaf_index: geom.last_leaf_index,
    };
    extract_subtree_proof(
        &ctx,
        SubtreeSpan {
            first_leaf: 0,
            sub_leaves: total_leaf_count,
            parent_slot: 0,
            owning_parent_slot: None,
            is_root: true,
        },
        payload.expected_root.as_bytes(),
        &mut proof_bytes,
    )?;

    if proof_bytes.len() != expected_proof_bytes {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
            expected_proof_bytes,
            actual_proof_bytes: proof_bytes.len(),
        });
    }

    let (slice_bytes, leading_leaf_prefix_bytes, trailing_leaf_suffix_bytes) =
        if payload.total_byte_length == 0 {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            let Ok(slice_start_usize) = usize::try_from(payload.slice_start) else {
                return Err(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                });
            };
            let Ok(slice_end_usize) = usize::try_from(slice_end) else {
                return Err(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                });
            };
            let Some(first_leaf_start) =
                slice_start_usize.checked_sub(geom.expected_leading_prefix_bytes)
            else {
                return Err(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                });
            };
            let Some(last_leaf_end) =
                slice_end_usize.checked_add(geom.expected_trailing_suffix_bytes)
            else {
                return Err(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                });
            };
            let leading = payload
                .object_bytes
                .get(first_leaf_start..slice_start_usize)
                .ok_or(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                })?
                .to_vec();
            let body = payload
                .object_bytes
                .get(slice_start_usize..slice_end_usize)
                .ok_or(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                })?
                .to_vec();
            let trailing = payload
                .object_bytes
                .get(slice_end_usize..last_leaf_end)
                .ok_or(CtMerkleError::SliceOutOfObjectBounds {
                    total_byte_length: payload.total_byte_length,
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                })?
                .to_vec();
            (body, leading, trailing)
        };

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(
        CtMerkleExtractedSlice {
            root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            first_leaf_index: geom.first_leaf_index,
            spanned_leaf_count: geom.spanned_leaf_count,
            final_leaf_byte_length: geom.final_leaf_byte_length,
            proof_bytes,
            slice_bytes,
            leading_leaf_prefix_bytes,
            trailing_leaf_suffix_bytes,
        },
    ))
}
