//! Incremental `O(log N)` bounded-stack `CtMerkleStreamingHasher` (zero `64 MiB` ceiling) and
//! `CtMerkleStreamingOutboardWriter` pre-order Bao outboard streamer for [`super`].

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::interface::{
    BoundedOutboardLengthParams, CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_HEADER_BYTES,
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_STACK_DEPTH, CT_MERKLE_PARENT_NODE_BYTES, CtMerkleError,
    CtMerkleGeometry, CtMerkleRoot64, CtMerkleRoot64ConstructorParams,
};
use super::interface_ops::{
    CtMerkleBuiltOutboard, CtMerkleBuiltOutboardReturn, CtMerkleFinalizedCommitment,
    CtMerkleFinalizedCommitmentReturn, CtMerkleStackNode, CtMerkleStreamChunkPayload,
    CtMerkleStreamProgress, CtMerkleStreamProgressReturn, CtMerkleStreamingHasher,
    CtMerkleStreamingHasherConstructorParams, CtMerkleStreamingHasherReturn,
    CtMerkleStreamingOutboardWriter, CtMerkleStreamingOutboardWriterConstructorParams,
    CtMerkleStreamingOutboardWriterReturn, TreeHasher,
};
use super::tree_math::{admit_tree_hasher, preorder_parent_slot};

const EMPTY_STACK_NODE: CtMerkleStackNode = CtMerkleStackNode {
    first_leaf: 0,
    sub_leaves: 0,
    chaining_value: [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES],
};

struct MergeRecord {
    first_leaf: u64,
    sub_leaves: u64,
    left_cv: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
    right_cv: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
}

fn write_preorder_node(
    outboard_bytes: &mut [u8],
    total_leaf_count: u64,
    record: &MergeRecord,
) -> Result<(), CtMerkleError> {
    let Some(parent_slot) =
        preorder_parent_slot(total_leaf_count, record.first_leaf, record.sub_leaves)
    else {
        return Err(CtMerkleError::StackDepthOverflow {
            max_depth: CT_MERKLE_MAX_STACK_DEPTH,
        });
    };
    let Ok(slot_usize) = usize::try_from(parent_slot) else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    let Some(node_start) = slot_usize
        .checked_mul(CT_MERKLE_PARENT_NODE_BYTES)
        .and_then(|o| o.checked_add(CT_MERKLE_HEADER_BYTES))
    else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    let Some(mid) = node_start.checked_add(CT_MERKLE_CHAINING_VALUE_BYTES) else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    let Some(node_end) = node_start.checked_add(CT_MERKLE_PARENT_NODE_BYTES) else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    let Some(left_dst) = outboard_bytes.get_mut(node_start..mid) else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    left_dst.copy_from_slice(&record.left_cv);
    let Some(right_dst) = outboard_bytes.get_mut(mid..node_end) else {
        return Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: outboard_bytes.len(),
            required_outboard_bytes: u64::MAX,
        });
    };
    right_dst.copy_from_slice(&record.right_cv);
    Ok(())
}

struct StackLeafPushCtx<'a> {
    hasher: &'a TreeHasher,
    stack: &'a mut [CtMerkleStackNode; CT_MERKLE_MAX_STACK_DEPTH],
    stack_len: &'a mut usize,
    leaf_index: u64,
    leaf_bytes: &'a [u8],
    is_final_leaf: bool,
    total_byte_length: u64,
}

fn push_non_root_leaf_to_stack(
    ctx: StackLeafPushCtx<'_>,
    mut on_merge: impl FnMut(&MergeRecord) -> Result<(), CtMerkleError>,
) -> Result<(), CtMerkleError> {
    let Some(leaf_cv) =
        ctx.hasher
            .hash_leaf(ctx.leaf_index, false, ctx.total_byte_length, ctx.leaf_bytes)
    else {
        return Err(CtMerkleError::StackDepthOverflow {
            max_depth: CT_MERKLE_MAX_STACK_DEPTH,
        });
    };
    let Some(slot) = ctx.stack.get_mut(*ctx.stack_len) else {
        return Err(CtMerkleError::StackDepthOverflow {
            max_depth: CT_MERKLE_MAX_STACK_DEPTH,
        });
    };
    *slot = CtMerkleStackNode {
        first_leaf: ctx.leaf_index,
        sub_leaves: 1,
        chaining_value: leaf_cv,
    };
    *ctx.stack_len = ctx
        .stack_len
        .checked_add(1)
        .ok_or(CtMerkleError::StackDepthOverflow {
            max_depth: CT_MERKLE_MAX_STACK_DEPTH,
        })?;

    while *ctx.stack_len >= 2 {
        let Some(right_idx) = ctx.stack_len.checked_sub(1) else {
            break;
        };
        let Some(left_idx) = ctx.stack_len.checked_sub(2) else {
            break;
        };
        let (Some(&left_node), Some(&right_node)) =
            (ctx.stack.get(left_idx), ctx.stack.get(right_idx))
        else {
            break;
        };
        if left_node.sub_leaves != right_node.sub_leaves {
            break;
        }
        let Some(merged_leaves) = left_node.sub_leaves.checked_add(right_node.sub_leaves) else {
            return Err(CtMerkleError::StackDepthOverflow {
                max_depth: CT_MERKLE_MAX_STACK_DEPTH,
            });
        };
        let is_root = ctx.is_final_leaf && *ctx.stack_len == 2;
        let parent_cv = ctx.hasher.hash_parent(
            is_root,
            ctx.total_byte_length,
            &left_node.chaining_value,
            &right_node.chaining_value,
        );
        on_merge(&MergeRecord {
            first_leaf: left_node.first_leaf,
            sub_leaves: merged_leaves,
            left_cv: left_node.chaining_value,
            right_cv: right_node.chaining_value,
        })?;
        if let Some(clear_right) = ctx.stack.get_mut(right_idx) {
            clear_right.zeroize();
        }
        if let Some(write_left) = ctx.stack.get_mut(left_idx) {
            *write_left = CtMerkleStackNode {
                first_leaf: left_node.first_leaf,
                sub_leaves: merged_leaves,
                chaining_value: parent_cv,
            };
        }
        *ctx.stack_len = right_idx;
    }
    Ok(())
}

fn fold_remaining_stack_to_root(
    hasher: &TreeHasher,
    stack: &mut [CtMerkleStackNode; CT_MERKLE_MAX_STACK_DEPTH],
    stack_len: &mut usize,
    total_byte_length: u64,
    mut on_merge: impl FnMut(&MergeRecord) -> Result<(), CtMerkleError>,
) -> Result<[u8; CT_MERKLE_CHAINING_VALUE_BYTES], CtMerkleError> {
    while *stack_len >= 2 {
        let Some(right_idx) = stack_len.checked_sub(1) else {
            break;
        };
        let Some(left_idx) = stack_len.checked_sub(2) else {
            break;
        };
        let (Some(&left_node), Some(&right_node)) = (stack.get(left_idx), stack.get(right_idx))
        else {
            break;
        };
        let Some(merged_leaves) = left_node.sub_leaves.checked_add(right_node.sub_leaves) else {
            return Err(CtMerkleError::StackDepthOverflow {
                max_depth: CT_MERKLE_MAX_STACK_DEPTH,
            });
        };
        let is_root = *stack_len == 2;
        let parent_cv = hasher.hash_parent(
            is_root,
            total_byte_length,
            &left_node.chaining_value,
            &right_node.chaining_value,
        );
        on_merge(&MergeRecord {
            first_leaf: left_node.first_leaf,
            sub_leaves: merged_leaves,
            left_cv: left_node.chaining_value,
            right_cv: right_node.chaining_value,
        })?;
        if let Some(clear_right) = stack.get_mut(right_idx) {
            clear_right.zeroize();
        }
        if let Some(write_left) = stack.get_mut(left_idx) {
            *write_left = CtMerkleStackNode {
                first_leaf: left_node.first_leaf,
                sub_leaves: merged_leaves,
                chaining_value: parent_cv,
            };
        }
        *stack_len = right_idx;
    }
    let Some(root_node) = stack.first() else {
        return Err(CtMerkleError::AllZeroRoot);
    };
    Ok(root_node.chaining_value)
}

struct ChunkAbsorbCtx<'a> {
    hasher: &'a TreeHasher,
    declared_total_bytes: Option<u64>,
    stack: &'a mut [CtMerkleStackNode; CT_MERKLE_MAX_STACK_DEPTH],
    stack_len: &'a mut usize,
    leaf_buffer: &'a mut [u8; CT_MERKLE_LEAF_BYTES],
    leaf_buffer_len: &'a mut usize,
    completed_leaves: &'a mut u64,
    absorbed_bytes: &'a mut u64,
}

fn absorb_chunk_into_state(
    ctx: ChunkAbsorbCtx<'_>,
    chunk_bytes: &[u8],
    mut on_merge: impl FnMut(&MergeRecord) -> Result<(), CtMerkleError>,
) -> CtMerkleStreamProgressReturn {
    if chunk_bytes.is_empty() {
        return Ok(CtMerkleStreamProgress {
            absorbed_byte_length: *ctx.absorbed_bytes,
            completed_leaf_count: *ctx.completed_leaves,
            stack_depth: *ctx.stack_len,
        });
    }
    let chunk_u64 =
        u64::try_from(chunk_bytes.len()).map_err(|_| CtMerkleError::StreamLengthOverflow {
            absorbed_bytes: *ctx.absorbed_bytes,
            chunk_bytes: chunk_bytes.len(),
        })?;
    let next_absorbed =
        ctx.absorbed_bytes
            .checked_add(chunk_u64)
            .ok_or(CtMerkleError::StreamLengthOverflow {
                absorbed_bytes: *ctx.absorbed_bytes,
                chunk_bytes: chunk_bytes.len(),
            })?;
    if let Some(declared) = ctx.declared_total_bytes
        && next_absorbed > declared
    {
        return Err(CtMerkleError::StreamExceedsDeclaredLength {
            declared_total_bytes: declared,
            attempted_total_bytes: next_absorbed,
        });
    }

    let mut cursor: usize = 0;
    while cursor < chunk_bytes.len() {
        if *ctx.leaf_buffer_len == CT_MERKLE_LEAF_BYTES {
            let flushed_index = *ctx.completed_leaves;
            push_non_root_leaf_to_stack(
                StackLeafPushCtx {
                    hasher: ctx.hasher,
                    stack: ctx.stack,
                    stack_len: ctx.stack_len,
                    leaf_index: flushed_index,
                    leaf_bytes: ctx.leaf_buffer.as_slice(),
                    is_final_leaf: false,
                    total_byte_length: 0,
                },
                &mut on_merge,
            )?;
            *ctx.completed_leaves =
                ctx.completed_leaves
                    .checked_add(1)
                    .ok_or(CtMerkleError::StackDepthOverflow {
                        max_depth: CT_MERKLE_MAX_STACK_DEPTH,
                    })?;
            ctx.leaf_buffer.zeroize();
            *ctx.leaf_buffer_len = 0;
        }
        let free_in_leaf = CT_MERKLE_LEAF_BYTES.saturating_sub(*ctx.leaf_buffer_len);
        let remaining_in_chunk = chunk_bytes.len().saturating_sub(cursor);
        let take = free_in_leaf.min(remaining_in_chunk);
        let chunk_end = cursor.checked_add(take).unwrap_or(cursor);
        let buf_end = ctx
            .leaf_buffer_len
            .checked_add(take)
            .unwrap_or(*ctx.leaf_buffer_len);
        if let (Some(src), Some(dst)) = (
            chunk_bytes.get(cursor..chunk_end),
            ctx.leaf_buffer.get_mut(*ctx.leaf_buffer_len..buf_end),
        ) {
            dst.copy_from_slice(src);
        }
        *ctx.leaf_buffer_len = buf_end;
        cursor = chunk_end;
    }

    *ctx.absorbed_bytes = next_absorbed;
    Ok(CtMerkleStreamProgress {
        absorbed_byte_length: *ctx.absorbed_bytes,
        completed_leaf_count: *ctx.completed_leaves,
        stack_depth: *ctx.stack_len,
    })
}

impl Drop for CtMerkleStreamingHasher {
    fn drop(&mut self) {
        self.leaf_buffer.zeroize();
        for slot in &mut self.stack {
            slot.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CtMerkleStreamingHasher {}

impl CtMerkleStreamingHasher {
    /// Initializes an `O(log N)` bounded-stack incremental `CT-MERKLE-512-4K-V1` commitment writer.
    pub fn try_new(
        params: CtMerkleStreamingHasherConstructorParams<'_>,
    ) -> CtMerkleStreamingHasherReturn {
        let hasher = admit_tree_hasher(params.compression_mode, params.verification_secret)?;
        Ok(Self {
            hasher,
            declared_total_bytes: params.declared_total_bytes,
            stack: [EMPTY_STACK_NODE; CT_MERKLE_MAX_STACK_DEPTH],
            stack_len: 0,
            leaf_buffer: [0_u8; CT_MERKLE_LEAF_BYTES],
            leaf_buffer_len: 0,
            completed_leaves: 0,
            absorbed_bytes: 0,
        })
    }

    /// Absorbs `payload.chunk_bytes` incrementally in `O(log N)` stack memory without buffering
    /// previously completed `4 KiB` leaves.
    pub fn update(
        &mut self,
        payload: CtMerkleStreamChunkPayload<'_>,
    ) -> CtMerkleStreamProgressReturn {
        absorb_chunk_into_state(
            ChunkAbsorbCtx {
                hasher: &self.hasher,
                declared_total_bytes: self.declared_total_bytes,
                stack: &mut self.stack,
                stack_len: &mut self.stack_len,
                leaf_buffer: &mut self.leaf_buffer,
                leaf_buffer_len: &mut self.leaf_buffer_len,
                completed_leaves: &mut self.completed_leaves,
                absorbed_bytes: &mut self.absorbed_bytes,
            },
            payload.chunk_bytes,
            |_| Ok(()),
        )
    }

    /// Returns cumulative bytes absorbed so far.
    #[must_use]
    pub const fn absorbed_byte_length(&self) -> u64 {
        self.absorbed_bytes
    }

    /// Returns the number of completed non-root `4 KiB` leaves flushed so far.
    #[must_use]
    pub const fn completed_leaf_count(&self) -> u64 {
        self.completed_leaves
    }

    /// Returns current `O(log N)` stack occupancy (`0..=64`).
    #[must_use]
    pub const fn stack_depth(&self) -> usize {
        self.stack_len
    }

    /// Finalizes the stream, folding remaining `O(log N)` stack entries into the length-bound
    /// `CT-MERKLE-512-4K-V1` root commitment.
    pub fn finalize(mut self) -> CtMerkleFinalizedCommitmentReturn {
        if let Some(declared) = self.declared_total_bytes
            && self.absorbed_bytes != declared
        {
            return Err(CtMerkleError::DeclaredLengthMismatch {
                declared_total_bytes: declared,
                actual_total_bytes: self.absorbed_bytes,
            });
        }
        let total_byte_length = self.absorbed_bytes;
        if self.completed_leaves == 0 {
            let leaf_slice = self.leaf_buffer.get(..self.leaf_buffer_len).unwrap_or(&[]);
            let Some(root_bytes) = self
                .hasher
                .hash_leaf(0, true, total_byte_length, leaf_slice)
            else {
                return Err(CtMerkleError::AllZeroRoot);
            };
            let root =
                CtMerkleRoot64::try_new(CtMerkleRoot64ConstructorParams { bytes: root_bytes })?;
            return Ok(CtMerkleFinalizedCommitment {
                root,
                total_byte_length,
                total_leaf_count: 1,
            });
        }

        let final_leaf_index = self.completed_leaves;
        let total_leaf_count =
            final_leaf_index
                .checked_add(1)
                .ok_or(CtMerkleError::StackDepthOverflow {
                    max_depth: CT_MERKLE_MAX_STACK_DEPTH,
                })?;
        let final_slice = self
            .leaf_buffer
            .get(..self.leaf_buffer_len)
            .unwrap_or(&[])
            .to_vec();
        push_non_root_leaf_to_stack(
            StackLeafPushCtx {
                hasher: &self.hasher,
                stack: &mut self.stack,
                stack_len: &mut self.stack_len,
                leaf_index: final_leaf_index,
                leaf_bytes: &final_slice,
                is_final_leaf: true,
                total_byte_length,
            },
            |_| Ok(()),
        )?;
        let root_bytes = fold_remaining_stack_to_root(
            &self.hasher,
            &mut self.stack,
            &mut self.stack_len,
            total_byte_length,
            |_| Ok(()),
        )?;
        let root = CtMerkleRoot64::try_new(CtMerkleRoot64ConstructorParams { bytes: root_bytes })?;
        Ok(CtMerkleFinalizedCommitment {
            root,
            total_byte_length,
            total_leaf_count,
        })
    }
}

impl Drop for CtMerkleStreamingOutboardWriter {
    fn drop(&mut self) {
        self.leaf_buffer.zeroize();
        for slot in &mut self.stack {
            slot.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CtMerkleStreamingOutboardWriter {}

impl CtMerkleStreamingOutboardWriter {
    /// Initializes an `O(log N)` bounded-stack pre-order Bao outboard streamer pre-sized to
    /// `8 + (total_leaf_count - 1) * 128` bytes within `params.max_outboard_bytes`.
    pub fn try_new(
        params: CtMerkleStreamingOutboardWriterConstructorParams<'_>,
    ) -> CtMerkleStreamingOutboardWriterReturn {
        let hasher = admit_tree_hasher(params.compression_mode, params.verification_secret)?;
        let outboard_len =
            CtMerkleGeometry::bounded_outboard_byte_length(BoundedOutboardLengthParams {
                total_byte_length: params.declared_total_bytes,
                max_outboard_bytes: params.max_outboard_bytes,
            })?;
        let total_leaf_count = CtMerkleGeometry::total_leaf_count(params.declared_total_bytes);
        let mut outboard_bytes = vec![0_u8; outboard_len];
        if let Some(hdr) = outboard_bytes.get_mut(..CT_MERKLE_HEADER_BYTES) {
            hdr.copy_from_slice(&params.declared_total_bytes.to_le_bytes());
        }
        Ok(Self {
            hasher,
            declared_total_bytes: params.declared_total_bytes,
            total_leaf_count,
            stack: [EMPTY_STACK_NODE; CT_MERKLE_MAX_STACK_DEPTH],
            stack_len: 0,
            leaf_buffer: [0_u8; CT_MERKLE_LEAF_BYTES],
            leaf_buffer_len: 0,
            completed_leaves: 0,
            absorbed_bytes: 0,
            outboard_bytes,
        })
    }

    /// Absorbs `payload.chunk_bytes` and writes every completed `(CV_L || CV_R)` parent node
    /// directly into its exact pre-order slot in `outboard_bytes`.
    pub fn update(
        &mut self,
        payload: CtMerkleStreamChunkPayload<'_>,
    ) -> CtMerkleStreamProgressReturn {
        let total_leaves = self.total_leaf_count;
        let outboard = &mut self.outboard_bytes;
        absorb_chunk_into_state(
            ChunkAbsorbCtx {
                hasher: &self.hasher,
                declared_total_bytes: Some(self.declared_total_bytes),
                stack: &mut self.stack,
                stack_len: &mut self.stack_len,
                leaf_buffer: &mut self.leaf_buffer,
                leaf_buffer_len: &mut self.leaf_buffer_len,
                completed_leaves: &mut self.completed_leaves,
                absorbed_bytes: &mut self.absorbed_bytes,
            },
            payload.chunk_bytes,
            |record| write_preorder_node(outboard, total_leaves, record),
        )
    }

    /// Finalizes the stream and returns the sealed `CT-MERKLE-512-4K-V1` root and `3.125%`
    /// pre-order Bao outboard.
    pub fn finalize(mut self) -> CtMerkleBuiltOutboardReturn {
        if self.absorbed_bytes != self.declared_total_bytes {
            return Err(CtMerkleError::DeclaredLengthMismatch {
                declared_total_bytes: self.declared_total_bytes,
                actual_total_bytes: self.absorbed_bytes,
            });
        }
        let total_byte_length = self.declared_total_bytes;
        let total_leaves = self.total_leaf_count;
        if self.completed_leaves == 0 {
            let leaf_slice = self.leaf_buffer.get(..self.leaf_buffer_len).unwrap_or(&[]);
            let Some(root_bytes) = self
                .hasher
                .hash_leaf(0, true, total_byte_length, leaf_slice)
            else {
                return Err(CtMerkleError::AllZeroRoot);
            };
            let root =
                CtMerkleRoot64::try_new(CtMerkleRoot64ConstructorParams { bytes: root_bytes })?;
            let outboard_bytes = std::mem::take(&mut self.outboard_bytes);
            return Ok(CtMerkleBuiltOutboard {
                root,
                total_byte_length,
                total_leaf_count: 1,
                outboard_bytes,
            });
        }

        let final_leaf_index = self.completed_leaves;
        let final_slice = self
            .leaf_buffer
            .get(..self.leaf_buffer_len)
            .unwrap_or(&[])
            .to_vec();
        {
            let outboard = &mut self.outboard_bytes;
            push_non_root_leaf_to_stack(
                StackLeafPushCtx {
                    hasher: &self.hasher,
                    stack: &mut self.stack,
                    stack_len: &mut self.stack_len,
                    leaf_index: final_leaf_index,
                    leaf_bytes: &final_slice,
                    is_final_leaf: true,
                    total_byte_length,
                },
                |record| write_preorder_node(outboard, total_leaves, record),
            )?;
        }
        let root_bytes = {
            let outboard = &mut self.outboard_bytes;
            fold_remaining_stack_to_root(
                &self.hasher,
                &mut self.stack,
                &mut self.stack_len,
                total_byte_length,
                |record| write_preorder_node(outboard, total_leaves, record),
            )?
        };
        let root = CtMerkleRoot64::try_new(CtMerkleRoot64ConstructorParams { bytes: root_bytes })?;
        let outboard_bytes = std::mem::take(&mut self.outboard_bytes);
        Ok(CtMerkleBuiltOutboard {
            root,
            total_byte_length,
            total_leaf_count: total_leaves,
            outboard_bytes,
        })
    }
}
