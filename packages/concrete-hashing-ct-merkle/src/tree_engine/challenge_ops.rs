//! Single-leaf custody-challenge proof generation (`AnswerChallenge`) and root-to-leaf audit verification
//! (`AuditChallenge`) for [`super`].

use protocol_products::merkle_commitment::{
    LeafGeometryParams, MerkleCustodyChallengeAuditPacketView, MerkleRootNarrowing,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CHALLENGE_NONCE_BYTES,
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
    CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_PARENT_NODE_BYTES,
};
use crate::error::{CtMerkleChallengeField, CtMerkleError};

use super::crypto::{
    OUTBOARD_HEADER_BYTES, TreeHasher, admit_compression_secret, compute_unbounded_outboard_bytes,
    leaf_slice_from_object, left_subtree_leaves, read_outboard_header, read_parent_node,
};
use super::interface::{
    CtMerkleAnswerChallengePayload, CtMerkleAuditChallengePayload, CtMerkleAuditedChallengeSummary,
    ExecuteCtMerkleTreeEngineReturn, ExecuteCtMerkleTreeEngineSuccessReturn,
};

/// Executes [`super::interface::CtMerkleTreeEngineOperation::AnswerChallenge`].
pub(super) fn execute_answer_challenge(
    payload: CtMerkleAnswerChallengePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let admitted_secret =
        admit_compression_secret(payload.compression_mode, payload.verification_secret)?;

    let request = payload.request;
    if request.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::CommitmentScheme,
        });
    }
    let target_root = match request.target_root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            });
        }
    };
    if request.challenge_nonce == [0_u8; CT_MERKLE_CHALLENGE_NONCE_BYTES] {
        return Err(CtMerkleError::AllZeroChallengeNonce);
    }

    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(request.total_byte_length);
    if request.challenged_leaf_index >= total_leaf_count {
        return Err(CtMerkleError::ChallengeLeafOutOfBounds {
            total_byte_length: request.total_byte_length,
            total_leaf_count,
            challenged_leaf_index: request.challenged_leaf_index,
        });
    }
    let Some(expected_leaf_bytes) =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: request.total_byte_length,
            leaf_index: request.challenged_leaf_index,
        })
    else {
        return Err(CtMerkleError::ChallengeLeafOutOfBounds {
            total_byte_length: request.total_byte_length,
            total_leaf_count,
            challenged_leaf_index: request.challenged_leaf_index,
        });
    };
    if request.expected_leaf_byte_length != expected_leaf_bytes {
        return Err(CtMerkleError::ChallengeLeafLengthMismatch {
            challenged_leaf_index: request.challenged_leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: usize::try_from(request.expected_leaf_byte_length)
                .unwrap_or(usize::MAX),
        });
    }

    if payload.outboard_bytes.len() > CT_MERKLE_MAX_OUTBOARD_BYTES {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    }
    let Some(expected_outboard_bytes) =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_outboard_byte_length(request.total_byte_length)
    else {
        return Err(CtMerkleError::OutboardExceedsCapacity {
            max_outboard_bytes: CT_MERKLE_MAX_OUTBOARD_BYTES,
            actual_outboard_bytes: compute_unbounded_outboard_bytes(request.total_byte_length),
        });
    };
    let actual_object_bytes = u64::try_from(payload.object_bytes.len()).unwrap_or(u64::MAX);
    if actual_object_bytes != request.total_byte_length {
        return Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: request.total_byte_length,
            actual_object_bytes,
        });
    }
    if payload.outboard_bytes.len() != expected_outboard_bytes {
        return Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            expected_outboard_bytes,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    }
    let Some(header_total_bytes) = read_outboard_header(payload.outboard_bytes) else {
        return Err(CtMerkleError::OutboardByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            expected_outboard_bytes,
            actual_outboard_bytes: payload.outboard_bytes.len(),
        });
    };
    if header_total_bytes != request.total_byte_length {
        return Err(CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: header_total_bytes,
            actual_object_bytes: request.total_byte_length,
        });
    }

    let Some(expected_path_bytes) = CT_MERKLE_COMMITMENT_SCHEME_ID
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length: request.total_byte_length,
            leaf_index: request.challenged_leaf_index,
        })
    else {
        return Err(CtMerkleError::ChallengePathByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            expected_path_bytes: CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
            actual_path_bytes: CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
        });
    };

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let Some(total_parent_nodes) = total_leaf_count.checked_sub(1) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: request.total_byte_length,
        });
    };
    let mut merkle_path_bytes = Vec::with_capacity(expected_path_bytes);
    merkle_path_bytes.extend_from_slice(&request.total_byte_length.to_le_bytes());

    let mut first_leaf: u64 = 0;
    let mut sub_leaves = total_leaf_count;
    let mut parent_slot: u64 = 0;
    let mut owning_parent_slot: Option<u64> = None;
    let mut is_root = true;
    let mut expected_cv = *target_root.as_bytes();

    while sub_leaves > 1 {
        let Some(parent_node) = read_parent_node(payload.outboard_bytes, parent_slot) else {
            return Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: parent_slot,
                total_parent_nodes,
            });
        };
        let parent_cv = hasher.hash_parent(
            is_root,
            request.total_byte_length,
            parent_node.left_cv,
            parent_node.right_cv,
        );
        if !bool::from(parent_cv.ct_eq(&expected_cv)) {
            return if is_root {
                Err(CtMerkleError::OutboardRootMismatch {
                    total_byte_length: request.total_byte_length,
                })
            } else {
                Err(CtMerkleError::OutboardParentChainingMismatch {
                    parent_node_index: parent_slot,
                    total_parent_nodes,
                })
            };
        }
        merkle_path_bytes.extend_from_slice(parent_node.node_bytes);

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
        if request.challenged_leaf_index < split_leaf {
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
        request.total_byte_length,
        request.challenged_leaf_index,
    ) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: request.total_byte_length,
        });
    };
    let Some(leaf_cv) = hasher.hash_leaf(
        request.challenged_leaf_index,
        is_root,
        request.total_byte_length,
        leaf_slice,
    ) else {
        return Err(CtMerkleError::OutboardRootMismatch {
            total_byte_length: request.total_byte_length,
        });
    };
    if !bool::from(leaf_cv.ct_eq(&expected_cv)) {
        return if is_root {
            Err(CtMerkleError::OutboardRootMismatch {
                total_byte_length: request.total_byte_length,
            })
        } else {
            Err(CtMerkleError::OutboardParentChainingMismatch {
                parent_node_index: owning_parent_slot.unwrap_or(0),
                total_parent_nodes,
            })
        };
    }

    if merkle_path_bytes.len() != expected_path_bytes {
        return Err(CtMerkleError::ChallengePathByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            expected_path_bytes,
            actual_path_bytes: merkle_path_bytes.len(),
        });
    }

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(
        MerkleCustodyChallengeAuditPacketView {
            scheme_id: CT_MERKLE_COMMITMENT_SCHEME_ID,
            challenge_nonce: request.challenge_nonce,
            target_root: target_root.into_merkle_root(),
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            leaf_bytes: leaf_slice.to_vec(),
            merkle_path_bytes,
        },
    ))
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::AuditChallenge`].
pub(super) fn execute_audit_challenge(
    payload: CtMerkleAuditChallengePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let admitted_secret =
        admit_compression_secret(payload.compression_mode, payload.verification_secret)?;

    let request = payload.request;
    let packet = payload.audit_packet;
    if request.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID
        || packet.scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID
    {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::CommitmentScheme,
        });
    }
    let request_root = match request.target_root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            });
        }
    };
    let packet_root = match packet.target_root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::CommitmentScheme,
            });
        }
    };

    if request.challenge_nonce == [0_u8; CT_MERKLE_CHALLENGE_NONCE_BYTES]
        || packet.challenge_nonce == [0_u8; CT_MERKLE_CHALLENGE_NONCE_BYTES]
    {
        return Err(CtMerkleError::AllZeroChallengeNonce);
    }
    if request.challenge_nonce != packet.challenge_nonce {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::ChallengeNonce,
        });
    }
    if !bool::from(request_root.as_bytes().ct_eq(packet_root.as_bytes())) {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::TargetRoot,
        });
    }
    if request.total_byte_length != packet.total_byte_length {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::TotalByteLength,
        });
    }
    if request.challenged_leaf_index != packet.challenged_leaf_index {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::ChallengedLeafIndex,
        });
    }

    let total_leaf_count =
        CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(request.total_byte_length);
    if request.challenged_leaf_index >= total_leaf_count {
        return Err(CtMerkleError::ChallengeLeafOutOfBounds {
            total_byte_length: request.total_byte_length,
            total_leaf_count,
            challenged_leaf_index: request.challenged_leaf_index,
        });
    }
    let Some(expected_leaf_bytes) =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: request.total_byte_length,
            leaf_index: request.challenged_leaf_index,
        })
    else {
        return Err(CtMerkleError::ChallengeLeafOutOfBounds {
            total_byte_length: request.total_byte_length,
            total_leaf_count,
            challenged_leaf_index: request.challenged_leaf_index,
        });
    };
    if request.expected_leaf_byte_length != expected_leaf_bytes {
        return Err(CtMerkleError::ChallengeLeafLengthMismatch {
            challenged_leaf_index: request.challenged_leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: usize::try_from(request.expected_leaf_byte_length)
                .unwrap_or(usize::MAX),
        });
    }
    let Ok(expected_leaf_usize) = usize::try_from(expected_leaf_bytes) else {
        return Err(CtMerkleError::ChallengeLeafLengthMismatch {
            challenged_leaf_index: request.challenged_leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: packet.leaf_bytes.len(),
        });
    };
    if packet.leaf_bytes.len() != expected_leaf_usize {
        return Err(CtMerkleError::ChallengeLeafLengthMismatch {
            challenged_leaf_index: request.challenged_leaf_index,
            expected_leaf_bytes,
            actual_leaf_bytes: packet.leaf_bytes.len(),
        });
    }

    let Some(expected_path_bytes) = CT_MERKLE_COMMITMENT_SCHEME_ID
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length: request.total_byte_length,
            leaf_index: request.challenged_leaf_index,
        })
    else {
        return Err(CtMerkleError::ChallengePathByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            expected_path_bytes: CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
            actual_path_bytes: packet.merkle_path_bytes.len(),
        });
    };
    if packet.merkle_path_bytes.len() != expected_path_bytes {
        return Err(CtMerkleError::ChallengePathByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            expected_path_bytes,
            actual_path_bytes: packet.merkle_path_bytes.len(),
        });
    }
    let Some(header_total_bytes) = read_outboard_header(&packet.merkle_path_bytes) else {
        return Err(CtMerkleError::ChallengePathByteLengthMismatch {
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            expected_path_bytes,
            actual_path_bytes: packet.merkle_path_bytes.len(),
        });
    };
    if header_total_bytes != request.total_byte_length {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::TotalByteLength,
        });
    }

    let auth_failed = || CtMerkleError::ChallengeAuthenticationFailed {
        total_byte_length: request.total_byte_length,
        challenged_leaf_index: request.challenged_leaf_index,
    };

    let hasher = TreeHasher::from_admitted_secret(admitted_secret);
    let mut cursor = OUTBOARD_HEADER_BYTES;
    let mut first_leaf: u64 = 0;
    let mut sub_leaves = total_leaf_count;
    let mut is_root = true;
    let mut expected_cv = *request_root.as_bytes();

    while sub_leaves > 1 {
        let Some(node_end) = cursor.checked_add(CT_MERKLE_PARENT_NODE_BYTES) else {
            return Err(auth_failed());
        };
        let Some(node) = packet.merkle_path_bytes.get(cursor..node_end) else {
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

        let parent_cv = hasher.hash_parent(is_root, request.total_byte_length, left_cv, right_cv);
        if !bool::from(parent_cv.ct_eq(&expected_cv)) {
            return Err(auth_failed());
        }

        let Some(left_leaves) = left_subtree_leaves(sub_leaves) else {
            return Err(auth_failed());
        };
        let Some(split_leaf) = first_leaf.checked_add(left_leaves) else {
            return Err(auth_failed());
        };
        if request.challenged_leaf_index < split_leaf {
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

    if cursor != packet.merkle_path_bytes.len() {
        return Err(auth_failed());
    }

    let Some(leaf_cv) = hasher.hash_leaf(
        request.challenged_leaf_index,
        is_root,
        request.total_byte_length,
        &packet.leaf_bytes,
    ) else {
        return Err(auth_failed());
    };
    if !bool::from(leaf_cv.ct_eq(&expected_cv)) {
        return Err(auth_failed());
    }

    Ok(ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
        CtMerkleAuditedChallengeSummary {
            target_root: request_root,
            challenge_nonce: request.challenge_nonce,
            total_byte_length: request.total_byte_length,
            challenged_leaf_index: request.challenged_leaf_index,
            verified_leaf_bytes: expected_leaf_bytes,
            verified_path_bytes: expected_path_bytes,
        },
    ))
}
