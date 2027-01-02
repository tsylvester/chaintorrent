//! Single-leaf `CT-MERKLE-512-4K-V1` Merkle inclusion proof extraction (`ExtractInclusion`) and
//! constant-time root-to-leaf verification (`VerifyInclusion`) for [`super`].

use subtle::ConstantTimeEq;

use super::interface::{
    BoundedOutboardLengthParams, CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_HEADER_BYTES,
    CT_MERKLE_MAX_INCLUSION_PATH_BYTES, CT_MERKLE_PARENT_NODE_BYTES, CtMerkleError,
    CtMerkleGeometry, CtMerkleLeafPositionParams,
};
use super::interface_ops::{
    CtMerkleExtractInclusionPayload, CtMerkleInclusionProof, CtMerkleVerifiedInclusionSummary,
    CtMerkleVerifyInclusionPayload, ExecuteCtMerkleReturn, ExecuteCtMerkleSuccessReturn,
};
use super::tree_math::{
    admit_tree_hasher, decode_u64le_header, leaf_slice_from_object, left_subtree_leaves,
    read_parent_node,
};

pub(super) fn execute_extract_inclusion(
    payload: CtMerkleExtractInclusionPayload<'_>,
) -> ExecuteCtMerkleReturn {
    let hasher = admit_tree_hasher(payload.compression_mode, payload.verification_secret)?;
    let total_leaf_count = CtMerkleGeometry::total_leaf_count(payload.total_byte_length);
    if payload.leaf_index >= total_leaf_count {
        return Err(CtMerkleError::InclusionLeafOutOfBounds {
            total_byte_length: payload.total_byte_length,
            total_leaf_count,
            leaf_index: payload.leaf_index,
        });
    }
    if payload.outboard_bytes.len() > payload.max_outboard_bytes {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: payload.max_outboard_bytes,
            required_outboard_bytes: u64::try_from(payload.outboard_bytes.len())
                .unwrap_or(u64::MAX),
        });
    }
    let expected_outboard_bytes =
        CtMerkleGeometry::bounded_outboard_byte_length(BoundedOutboardLengthParams {
            total_byte_length: payload.total_byte_length,
            max_outboard_bytes: payload.max_outboard_bytes,
        })?;
    let actual_object_bytes = u64::try_from(payload.object_bytes.len()).unwrap_or(u64::MAX);
    if actual_object_bytes != payload.total_byte_length {
        return Err(CtMerkleError::DeclaredLengthMismatch {
            declared_total_bytes: payload.total_byte_length,
            actual_total_bytes: actual_object_bytes,
        });
    }
    if payload.outboard_bytes.len() != expected_outboard_bytes {
        return Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: payload.total_byte_length,
            expected_outboard_bytes,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    }
    let header_total_bytes = decode_u64le_header(payload.outboard_bytes)?;
    if header_total_bytes != payload.total_byte_length {
        return Err(CtMerkleError::OutboardHeaderLengthMismatch {
            expected_total_bytes: payload.total_byte_length,
            header_total_bytes,
        });
    }

    let Some(expected_path_bytes) =
        CtMerkleGeometry::expected_inclusion_path_byte_length(CtMerkleLeafPositionParams {
            total_byte_length: payload.total_byte_length,
            leaf_index: payload.leaf_index,
        })
    else {
        return Err(CtMerkleError::InclusionPathByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_path_bytes: CT_MERKLE_MAX_INCLUSION_PATH_BYTES,
            actual_path_bytes: CT_MERKLE_MAX_INCLUSION_PATH_BYTES,
        });
    };

    let total_parent_nodes = total_leaf_count.saturating_sub(1);
    let mut inclusion_path_bytes = Vec::with_capacity(expected_path_bytes);
    inclusion_path_bytes.extend_from_slice(&payload.total_byte_length.to_le_bytes());

    let mut first_leaf: u64 = 0;
    let mut sub_leaves = total_leaf_count;
    let mut parent_slot: u64 = 0;
    let mut owning_parent_slot: Option<u64> = None;
    let mut is_root = true;
    let mut expected_cv = *payload.expected_root.as_bytes();

    while sub_leaves > 1 {
        let Some(parent_node) = read_parent_node(payload.outboard_bytes, parent_slot) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: parent_slot,
                total_parent_nodes,
            });
        };
        let parent_cv = hasher.hash_parent(
            is_root,
            payload.total_byte_length,
            parent_node.left_cv,
            parent_node.right_cv,
        );
        if !bool::from(parent_cv.ct_eq(&expected_cv)) {
            return if is_root {
                Err(CtMerkleError::OutboardRootMismatch {
                    total_byte_length: payload.total_byte_length,
                })
            } else {
                Err(CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: parent_slot,
                    total_parent_nodes,
                })
            };
        }
        inclusion_path_bytes.extend_from_slice(parent_node.node_bytes);

        let Some(left_leaves) = left_subtree_leaves(sub_leaves) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: parent_slot,
                total_parent_nodes,
            });
        };
        let Some(split_leaf) = first_leaf.checked_add(left_leaves) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: parent_slot,
                total_parent_nodes,
            });
        };
        owning_parent_slot = Some(parent_slot);
        if payload.leaf_index < split_leaf {
            expected_cv.copy_from_slice(parent_node.left_cv);
            parent_slot = parent_slot.checked_add(1).ok_or(
                CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: parent_slot,
                    total_parent_nodes,
                },
            )?;
            sub_leaves = left_leaves;
        } else {
            expected_cv.copy_from_slice(parent_node.right_cv);
            parent_slot = parent_slot.checked_add(left_leaves).ok_or(
                CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: parent_slot,
                    total_parent_nodes,
                },
            )?;
            first_leaf = split_leaf;
            sub_leaves = sub_leaves.checked_sub(left_leaves).ok_or(
                CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: parent_slot,
                    total_parent_nodes,
                },
            )?;
        }
        is_root = false;
    }

    let Some(leaf_slice) = leaf_slice_from_object(
        payload.object_bytes,
        payload.total_byte_length,
        payload.leaf_index,
    ) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: payload.total_byte_length,
        });
    };
    let Some(leaf_cv) = hasher.hash_leaf(
        payload.leaf_index,
        is_root,
        payload.total_byte_length,
        leaf_slice,
    ) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: payload.total_byte_length,
        });
    };
    if !bool::from(leaf_cv.ct_eq(&expected_cv)) {
        return if is_root {
            Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: payload.total_byte_length,
            })
        } else {
            Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: owning_parent_slot.unwrap_or(0),
                total_parent_nodes,
            })
        };
    }

    if inclusion_path_bytes.len() != expected_path_bytes {
        return Err(CtMerkleError::InclusionPathByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_path_bytes,
            actual_path_bytes: inclusion_path_bytes.len(),
        });
    }

    Ok(ExecuteCtMerkleSuccessReturn::ExtractedInclusion(
        CtMerkleInclusionProof {
            root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            leaf_index: payload.leaf_index,
            leaf_bytes: leaf_slice.to_vec(),
            inclusion_path_bytes,
        },
    ))
}

pub(super) fn execute_verify_inclusion(
    payload: CtMerkleVerifyInclusionPayload<'_>,
) -> ExecuteCtMerkleReturn {
    let hasher = admit_tree_hasher(payload.compression_mode, payload.verification_secret)?;
    let total_leaf_count = CtMerkleGeometry::total_leaf_count(payload.total_byte_length);
    if payload.leaf_index >= total_leaf_count {
        return Err(CtMerkleError::InclusionLeafOutOfBounds {
            total_byte_length: payload.total_byte_length,
            total_leaf_count,
            leaf_index: payload.leaf_index,
        });
    }
    let Some(expected_leaf_bytes) =
        CtMerkleGeometry::expected_leaf_byte_length(CtMerkleLeafPositionParams {
            total_byte_length: payload.total_byte_length,
            leaf_index: payload.leaf_index,
        })
    else {
        return Err(CtMerkleError::InclusionLeafOutOfBounds {
            total_byte_length: payload.total_byte_length,
            total_leaf_count,
            leaf_index: payload.leaf_index,
        });
    };
    let Ok(expected_leaf_usize) = usize::try_from(expected_leaf_bytes) else {
        return Err(CtMerkleError::InclusionLeafByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: payload.leaf_bytes.len(),
        });
    };
    if payload.leaf_bytes.len() != expected_leaf_usize {
        return Err(CtMerkleError::InclusionLeafByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: payload.leaf_bytes.len(),
        });
    }

    let header_total_bytes = decode_u64le_header(payload.inclusion_path_bytes)?;
    let Some(expected_path_bytes) =
        CtMerkleGeometry::expected_inclusion_path_byte_length(CtMerkleLeafPositionParams {
            total_byte_length: payload.total_byte_length,
            leaf_index: payload.leaf_index,
        })
    else {
        return Err(CtMerkleError::InclusionPathByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_path_bytes: CT_MERKLE_MAX_INCLUSION_PATH_BYTES,
            actual_path_bytes: payload.inclusion_path_bytes.len(),
        });
    };
    if payload.inclusion_path_bytes.len() != expected_path_bytes {
        return Err(CtMerkleError::InclusionPathByteLengthMismatch {
            leaf_index: payload.leaf_index,
            expected_path_bytes,
            actual_path_bytes: payload.inclusion_path_bytes.len(),
        });
    }
    if header_total_bytes != payload.total_byte_length {
        return Err(CtMerkleError::InclusionPathHeaderMismatch {
            expected_total_bytes: payload.total_byte_length,
            header_total_bytes,
        });
    }

    let auth_failed = || CtMerkleError::InclusionAuthenticationFailed {
        total_byte_length: payload.total_byte_length,
        leaf_index: payload.leaf_index,
    };

    let mut cursor = CT_MERKLE_HEADER_BYTES;
    let mut first_leaf: u64 = 0;
    let mut sub_leaves = total_leaf_count;
    let mut is_root = true;
    let mut expected_cv = *payload.expected_root.as_bytes();

    while sub_leaves > 1 {
        let Some(node_end) = cursor.checked_add(CT_MERKLE_PARENT_NODE_BYTES) else {
            return Err(auth_failed());
        };
        let Some(node) = payload.inclusion_path_bytes.get(cursor..node_end) else {
            return Err(auth_failed());
        };
        cursor = node_end;
        let Some(left_cv) = node.get(..CT_MERKLE_CHAINING_VALUE_BYTES) else {
            return Err(auth_failed());
        };
        let Some(right_cv) = node.get(CT_MERKLE_CHAINING_VALUE_BYTES..CT_MERKLE_PARENT_NODE_BYTES)
        else {
            return Err(auth_failed());
        };

        let parent_cv = hasher.hash_parent(is_root, payload.total_byte_length, left_cv, right_cv);
        if !bool::from(parent_cv.ct_eq(&expected_cv)) {
            return Err(auth_failed());
        }

        let Some(left_leaves) = left_subtree_leaves(sub_leaves) else {
            return Err(auth_failed());
        };
        let Some(split_leaf) = first_leaf.checked_add(left_leaves) else {
            return Err(auth_failed());
        };
        if payload.leaf_index < split_leaf {
            expected_cv.copy_from_slice(left_cv);
            sub_leaves = left_leaves;
        } else {
            expected_cv.copy_from_slice(right_cv);
            first_leaf = split_leaf;
            sub_leaves = sub_leaves
                .checked_sub(left_leaves)
                .ok_or_else(auth_failed)?;
        }
        is_root = false;
    }

    if cursor != payload.inclusion_path_bytes.len() {
        return Err(auth_failed());
    }

    let Some(leaf_cv) = hasher.hash_leaf(
        payload.leaf_index,
        is_root,
        payload.total_byte_length,
        payload.leaf_bytes,
    ) else {
        return Err(auth_failed());
    };
    if !bool::from(leaf_cv.ct_eq(&expected_cv)) {
        return Err(auth_failed());
    }

    Ok(ExecuteCtMerkleSuccessReturn::VerifiedInclusion(
        CtMerkleVerifiedInclusionSummary {
            root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            leaf_index: payload.leaf_index,
            verified_leaf_bytes: expected_leaf_bytes,
            verified_path_bytes: expected_path_bytes,
        },
    ))
}
