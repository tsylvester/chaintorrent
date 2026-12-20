//! Pre-order Bao outboard construction (`BuildOutboard`) and full-tree verification (`VerifyOutboard`) for
//! [`super`].

use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};
#[cfg(test)]
use subtle::ConstantTimeEq;

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_MAX_OUTBOARD_BYTES,
    CT_MERKLE_PARENT_NODE_BYTES,
};
use crate::error::CtMerkleError;

use super::crypto::{
    OUTBOARD_HEADER_BYTES, TreeHasher, admit_compression_secret, compute_unbounded_outboard_bytes,
    leaf_slice_from_object, left_subtree_leaves,
};
#[cfg(test)]
use super::crypto::{read_outboard_header, read_parent_node};
use super::interface::{
    CtMerkleBuildOutboardPayload, CtMerkleBuiltOutboard, ExecuteCtMerkleTreeEngineReturn,
    ExecuteCtMerkleTreeEngineSuccessReturn, SubtreeChainingReturn,
};
#[cfg(test)]
use super::interface::{CtMerkleVerifiedOutboardSummary, CtMerkleVerifyOutboardPayload};

struct BuildTreeCtx<'a> {
    hasher: &'a TreeHasher,
    object_bytes: &'a [u8],
    total_byte_length: u64,
}

fn build_subtree(
    ctx: &BuildTreeCtx<'_>,
    first_leaf: u64,
    sub_leaves: u64,
    parent_slot: u64,
    is_root: bool,
    outboard_bytes: &mut [u8],
) -> SubtreeChainingReturn {
    if sub_leaves <= 1 {
        let Some(leaf_slice) =
            leaf_slice_from_object(ctx.object_bytes, ctx.total_byte_length, first_leaf)
        else {
            return Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: ctx.total_byte_length,
                actual_object_bytes: u64::try_from(ctx.object_bytes.len()).unwrap_or(u64::MAX),
            });
        };
        let Some(cv) = ctx
            .hasher
            .hash_leaf(first_leaf, is_root, ctx.total_byte_length, leaf_slice)
        else {
            return Err(CtMerkleError::ObjectLengthMismatch {
                declared_total_bytes: ctx.total_byte_length,
                actual_object_bytes: u64::try_from(ctx.object_bytes.len()).unwrap_or(u64::MAX),
            });
        };
        return Ok(cv);
    }

    let Some(left_leaves) = left_subtree_leaves(sub_leaves) else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        });
    };
    let Some(right_leaves) = sub_leaves.checked_sub(left_leaves) else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        });
    };
    let Some(left_slot) = parent_slot.checked_add(1) else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        });
    };
    let Some(right_slot) = parent_slot.checked_add(left_leaves) else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        });
    };
    let Some(split_leaf) = first_leaf.checked_add(left_leaves) else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        });
    };

    let left_cv = build_subtree(
        ctx,
        first_leaf,
        left_leaves,
        left_slot,
        false,
        outboard_bytes,
    )?;
    let right_cv = build_subtree(
        ctx,
        split_leaf,
        right_leaves,
        right_slot,
        false,
        outboard_bytes,
    )?;

    let slot_usize =
        usize::try_from(parent_slot).map_err(|_| CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        })?;
    let node_start = slot_usize
        .checked_mul(CT_MERKLE_PARENT_NODE_BYTES)
        .and_then(|off| off.checked_add(OUTBOARD_HEADER_BYTES))
        .ok_or(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        })?;
    let mid = node_start
        .checked_add(CT_MERKLE_CHAINING_VALUE_BYTES)
        .ok_or(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        })?;
    let node_end = node_start.checked_add(CT_MERKLE_PARENT_NODE_BYTES).ok_or(
        CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: outboard_bytes.len(),
        },
    )?;

    if let Some(left_dst) = outboard_bytes.get_mut(node_start..mid) {
        left_dst.copy_from_slice(&left_cv);
    }
    if let Some(right_dst) = outboard_bytes.get_mut(mid..node_end) {
        right_dst.copy_from_slice(&right_cv);
    }

    Ok(ctx
        .hasher
        .hash_parent(is_root, ctx.total_byte_length, &left_cv, &right_cv))
}

#[cfg(test)]
struct VerifyTreeCtx<'a> {
    hasher: &'a TreeHasher,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    total_byte_length: u64,
    total_parent_nodes: u64,
}

#[cfg(test)]
fn verify_subtree(
    ctx: &VerifyTreeCtx<'_>,
    first_leaf: u64,
    sub_leaves: u64,
    parent_slot: u64,
    is_root: bool,
) -> SubtreeChainingReturn {
    if sub_leaves <= 1 {
        let Some(leaf_slice) =
            leaf_slice_from_object(ctx.object_bytes, ctx.total_byte_length, first_leaf)
        else {
            return Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: ctx.total_byte_length,
            });
        };
        let Some(cv) = ctx
            .hasher
            .hash_leaf(first_leaf, is_root, ctx.total_byte_length, leaf_slice)
        else {
            return Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: ctx.total_byte_length,
            });
        };
        return Ok(cv);
    }

    let Some(left_leaves) = left_subtree_leaves(sub_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(right_leaves) = sub_leaves.checked_sub(left_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(left_slot) = parent_slot.checked_add(1) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(right_slot) = parent_slot.checked_add(left_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };
    let Some(split_leaf) = first_leaf.checked_add(left_leaves) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };

    let actual_left = verify_subtree(ctx, first_leaf, left_leaves, left_slot, false)?;
    let actual_right = verify_subtree(ctx, split_leaf, right_leaves, right_slot, false)?;

    let Some(parent_node) = read_parent_node(ctx.outboard_bytes, parent_slot) else {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    };

    let left_matches = bool::from(actual_left.ct_eq(parent_node.left_cv));
    let right_matches = bool::from(actual_right.ct_eq(parent_node.right_cv));
    if !(left_matches && right_matches) {
        return Err(CtMerkleError::OutboardParentChainingMismatch {
            parent_node_index: parent_slot,
            total_parent_nodes: ctx.total_parent_nodes,
        });
    }

    Ok(ctx.hasher.hash_parent(
        is_root,
        ctx.total_byte_length,
        parent_node.left_cv,
        parent_node.right_cv,
    ))
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::BuildOutboard`].
pub(super) fn execute_build_outboard(
    payload: CtMerkleBuildOutboardPayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let admitted_secret =
        admit_compression_secret(payload.compression_mode, payload.verification_secret)?;

    let Some(expected_outboard_bytes) =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_outboard_byte_length(payload.declared_total_bytes)
    else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: compute_unbounded_outboard_bytes(payload.declared_total_bytes),
        });
    };

    let actual_object_bytes = u64::try_from(payload.object_bytes.len()).unwrap_or(u64::MAX);
    if actual_object_bytes != payload.declared_total_bytes {
        return Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: payload.declared_total_bytes,
            actual_object_bytes,
        });
    }

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(payload.declared_total_bytes);
    let mut outboard_bytes = vec![0_u8; expected_outboard_bytes];
    if let Some(header_dst) = outboard_bytes.get_mut(..OUTBOARD_HEADER_BYTES) {
        header_dst.copy_from_slice(&payload.declared_total_bytes.to_le_bytes());
    }

    let ctx = BuildTreeCtx {
        hasher: &hasher,
        object_bytes: payload.object_bytes,
        total_byte_length: payload.declared_total_bytes,
    };
    let root_bytes = build_subtree(&ctx, 0, total_leaf_count, 0, true, &mut outboard_bytes)?;
    let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes })
        .map_err(|_| CtMerkleError::AllZeroMerkleRoot)?;

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(
        CtMerkleBuiltOutboard {
            root,
            total_byte_length: payload.declared_total_bytes,
            total_leaf_count,
            outboard_bytes,
        },
    ))
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::VerifyOutboard`].
#[cfg(test)]
pub(super) fn execute_verify_outboard(
    payload: CtMerkleVerifyOutboardPayload<'_>,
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
        return Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: header_total_bytes,
            actual_object_bytes: payload.total_byte_length,
        });
    }

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(payload.total_byte_length);
    let Some(total_parent_nodes) = total_leaf_count.checked_sub(1) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: payload.total_byte_length,
        });
    };
    let ctx = VerifyTreeCtx {
        hasher: &hasher,
        object_bytes: payload.object_bytes,
        outboard_bytes: payload.outboard_bytes,
        total_byte_length: payload.total_byte_length,
        total_parent_nodes,
    };

    let computed_root = verify_subtree(&ctx, 0, total_leaf_count, 0, true)?;
    if !bool::from(computed_root.ct_eq(payload.expected_root.as_bytes())) {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: payload.total_byte_length,
        });
    }

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
        CtMerkleVerifiedOutboardSummary {
            root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            total_leaf_count,
            verified_parent_nodes: total_parent_nodes,
        },
    ))
}
