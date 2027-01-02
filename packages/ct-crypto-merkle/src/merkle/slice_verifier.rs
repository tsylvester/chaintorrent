//! Verified-streaming slice extraction (`ExtractSlice`) and `O(log N)` bounded-stack incremental
//! verified-streaming slice reader (`CtMerkleStreamingSliceVerifier`) for [`super`].

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::interface::{
    BoundedOutboardLengthParams, CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_HEADER_BYTES,
    CT_MERKLE_LEAF_BYTES, CT_MERKLE_MAX_STACK_DEPTH, CT_MERKLE_PARENT_NODE_BYTES, CtMerkleError,
    CtMerkleGeometry, CtMerkleSliceRangeParams,
};
use super::interface_ops::{
    CtMerkleExtractSlicePayload, CtMerkleExtractedSlice, CtMerkleFinalizedSliceVerification,
    CtMerkleFinalizedSliceVerificationReturn, CtMerkleStreamChunkPayload,
    CtMerkleStreamingSliceVerifier, CtMerkleStreamingSliceVerifierConstructorParams,
    CtMerkleStreamingSliceVerifierReturn, CtMerkleVerifiedChunk, CtMerkleVerifiedChunkReturn,
    CtMerkleVerifiedSliceResult, CtMerkleVerifiedSliceSummary, CtMerkleVerifySlicePayload,
    ExecuteCtMerkleReturn, ExecuteCtMerkleSuccessReturn, TreeHasher, VerifySubtreeFrame,
};
use super::tree_math::{
    admit_tree_hasher, decode_u64le_header, leaf_slice_from_object, left_subtree_leaves,
    read_parent_node,
};

const EMPTY_VERIFY_FRAME: VerifySubtreeFrame = VerifySubtreeFrame {
    first_leaf: 0,
    sub_leaves: 0,
    is_root: false,
    expected_cv: [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES],
};

struct ExtractSliceCtx<'a> {
    hasher: &'a TreeHasher,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    total_byte_length: u64,
    total_parent_nodes: u64,
    first_leaf_index: u64,
    last_leaf_index: u64,
}

struct ExtractSubtreeSpan {
    first_leaf: u64,
    sub_leaves: u64,
    parent_slot: u64,
    owning_parent_slot: Option<u64>,
    is_root: bool,
}

fn extract_subtree_proof(
    ctx: &ExtractSliceCtx<'_>,
    span: ExtractSubtreeSpan,
    expected_cv: &[u8],
    proof_bytes: &mut Vec<u8>,
) -> Result<(), CtMerkleError> {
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
            ExtractSubtreeSpan {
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
            ExtractSubtreeSpan {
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

pub(super) fn execute_extract_slice(
    payload: CtMerkleExtractSlicePayload<'_>,
) -> ExecuteCtMerkleReturn {
    let hasher = admit_tree_hasher(payload.compression_mode, payload.verification_secret)?;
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

    let geom = CtMerkleGeometry::compute_slice_geometry(CtMerkleSliceRangeParams {
        total_byte_length: payload.total_byte_length,
        slice_start: payload.slice_start,
        slice_byte_length: payload.slice_byte_length,
    })?;

    let total_leaf_count = CtMerkleGeometry::total_leaf_count(payload.total_byte_length);
    let total_parent_nodes = total_leaf_count.saturating_sub(1);
    let mut proof_bytes = Vec::with_capacity(geom.expected_proof_bytes);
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
        ExtractSubtreeSpan {
            first_leaf: 0,
            sub_leaves: total_leaf_count,
            parent_slot: 0,
            owning_parent_slot: None,
            is_root: true,
        },
        payload.expected_root.as_bytes(),
        &mut proof_bytes,
    )?;

    if proof_bytes.len() != geom.expected_proof_bytes {
        return Err(CtMerkleError::SliceProofByteLengthMismatch {
            expected_proof_bytes: geom.expected_proof_bytes,
            actual_proof_bytes: proof_bytes.len(),
        });
    }

    let (slice_bytes, leading_leaf_prefix_bytes, trailing_leaf_suffix_bytes) =
        if payload.total_byte_length == 0 {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            let slice_end = payload
                .slice_start
                .checked_add(u64::from(payload.slice_byte_length))
                .ok_or(CtMerkleError::SliceRangeOverflow {
                    slice_start: payload.slice_start,
                    slice_byte_length: payload.slice_byte_length,
                })?;
            let out_of_bounds = || CtMerkleError::SliceOutOfBounds {
                total_byte_length: payload.total_byte_length,
                slice_start: payload.slice_start,
                slice_byte_length: payload.slice_byte_length,
            };
            let start_usize = usize::try_from(payload.slice_start).map_err(|_| out_of_bounds())?;
            let end_usize = usize::try_from(slice_end).map_err(|_| out_of_bounds())?;
            let first_leaf_start = start_usize
                .checked_sub(geom.leading_leaf_prefix_bytes)
                .ok_or_else(out_of_bounds)?;
            let last_leaf_end = end_usize
                .checked_add(geom.trailing_leaf_suffix_bytes)
                .ok_or_else(out_of_bounds)?;
            let leading = payload
                .object_bytes
                .get(first_leaf_start..start_usize)
                .ok_or_else(out_of_bounds)?
                .to_vec();
            let body = payload
                .object_bytes
                .get(start_usize..end_usize)
                .ok_or_else(out_of_bounds)?
                .to_vec();
            let trailing = payload
                .object_bytes
                .get(end_usize..last_leaf_end)
                .ok_or_else(out_of_bounds)?
                .to_vec();
            (body, leading, trailing)
        };

    Ok(ExecuteCtMerkleSuccessReturn::ExtractedSlice(
        CtMerkleExtractedSlice {
            root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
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

impl Drop for CtMerkleStreamingSliceVerifier {
    fn drop(&mut self) {
        self.leaf_buffer.zeroize();
        self.trailing_leaf_suffix_bytes.zeroize();
        for frame in &mut self.verify_stack {
            frame.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CtMerkleStreamingSliceVerifier {}

impl CtMerkleStreamingSliceVerifier {
    const fn auth_failed_error(&self) -> CtMerkleError {
        CtMerkleError::SliceAuthenticationFailed {
            total_byte_length: self.total_byte_length,
            slice_start: self.slice_start,
            slice_byte_length: self.slice_byte_length,
        }
    }

    fn push_verify_frame(&mut self, frame: VerifySubtreeFrame) -> Result<(), CtMerkleError> {
        let Some(slot) = self.verify_stack.get_mut(self.verify_stack_len) else {
            return Err(CtMerkleError::StackDepthOverflow {
                max_depth: CT_MERKLE_MAX_STACK_DEPTH,
            });
        };
        *slot = frame;
        self.verify_stack_len =
            self.verify_stack_len
                .checked_add(1)
                .ok_or(CtMerkleError::StackDepthOverflow {
                    max_depth: CT_MERKLE_MAX_STACK_DEPTH,
                })?;
        Ok(())
    }

    fn pop_verify_frame(&mut self) -> Result<VerifySubtreeFrame, CtMerkleError> {
        let next_len = self
            .verify_stack_len
            .checked_sub(1)
            .ok_or_else(|| self.auth_failed_error())?;
        let Some(&frame) = self.verify_stack.get(next_len) else {
            return Err(self.auth_failed_error());
        };
        if let Some(clear_slot) = self.verify_stack.get_mut(next_len) {
            clear_slot.zeroize();
        }
        self.verify_stack_len = next_len;
        Ok(frame)
    }

    fn advance_stack_to_current_leaf(&mut self) -> Result<(), CtMerkleError> {
        loop {
            let Some(top_idx) = self.verify_stack_len.checked_sub(1) else {
                return Err(self.auth_failed_error());
            };
            let Some(&top_frame) = self.verify_stack.get(top_idx) else {
                return Err(self.auth_failed_error());
            };
            if top_frame.sub_leaves <= 1 {
                if top_frame.first_leaf != self.current_leaf_index {
                    return Err(self.auth_failed_error());
                }
                return Ok(());
            }

            let frame = self.pop_verify_frame()?;
            let node_end = self
                .proof_cursor
                .checked_add(CT_MERKLE_PARENT_NODE_BYTES)
                .ok_or_else(|| self.auth_failed_error())?;
            let Some(node_bytes) = self.proof_bytes.get(self.proof_cursor..node_end) else {
                return Err(self.auth_failed_error());
            };
            self.proof_cursor = node_end;
            let Some(left_slice) = node_bytes.get(..CT_MERKLE_CHAINING_VALUE_BYTES) else {
                return Err(self.auth_failed_error());
            };
            let Some(right_slice) =
                node_bytes.get(CT_MERKLE_CHAINING_VALUE_BYTES..CT_MERKLE_PARENT_NODE_BYTES)
            else {
                return Err(self.auth_failed_error());
            };

            let parent_cv = self.hasher.hash_parent(
                frame.is_root,
                self.total_byte_length,
                left_slice,
                right_slice,
            );
            if !bool::from(parent_cv.ct_eq(&frame.expected_cv)) {
                return Err(self.auth_failed_error());
            }

            let left_leaves =
                left_subtree_leaves(frame.sub_leaves).ok_or_else(|| self.auth_failed_error())?;
            let right_leaves = frame
                .sub_leaves
                .checked_sub(left_leaves)
                .ok_or_else(|| self.auth_failed_error())?;
            let split_leaf = frame
                .first_leaf
                .checked_add(left_leaves)
                .ok_or_else(|| self.auth_failed_error())?;

            let mut left_cv = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
            left_cv.copy_from_slice(left_slice);
            let mut right_cv = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
            right_cv.copy_from_slice(right_slice);

            if self.geometry.last_leaf_index >= split_leaf {
                self.push_verify_frame(VerifySubtreeFrame {
                    first_leaf: split_leaf,
                    sub_leaves: right_leaves,
                    is_root: false,
                    expected_cv: right_cv,
                })?;
            }
            if self.geometry.first_leaf_index < split_leaf {
                self.push_verify_frame(VerifySubtreeFrame {
                    first_leaf: frame.first_leaf,
                    sub_leaves: left_leaves,
                    is_root: false,
                    expected_cv: left_cv,
                })?;
            }
        }
    }

    /// Validates slice geometry, boundary-leaf witness widths, and pre-order proof header, and
    /// authenticates the pre-order Bao ancestor path down to `first_leaf_index` in `O(log N)`
    /// bounded stack memory.
    pub fn try_new(
        params: CtMerkleStreamingSliceVerifierConstructorParams<'_>,
    ) -> CtMerkleStreamingSliceVerifierReturn {
        let hasher = admit_tree_hasher(params.compression_mode, params.verification_secret)?;
        let geometry = CtMerkleGeometry::compute_slice_geometry(CtMerkleSliceRangeParams {
            total_byte_length: params.total_byte_length,
            slice_start: params.slice_start,
            slice_byte_length: params.slice_byte_length,
        })?;
        if params.leading_leaf_prefix_bytes.len() != geometry.leading_leaf_prefix_bytes
            || params.trailing_leaf_suffix_bytes.len() != geometry.trailing_leaf_suffix_bytes
        {
            return Err(CtMerkleError::SliceBoundaryWitnessLengthMismatch {
                expected_leading_prefix_bytes: geometry.leading_leaf_prefix_bytes,
                actual_leading_prefix_bytes: params.leading_leaf_prefix_bytes.len(),
                expected_trailing_suffix_bytes: geometry.trailing_leaf_suffix_bytes,
                actual_trailing_suffix_bytes: params.trailing_leaf_suffix_bytes.len(),
            });
        }
        let header_total_bytes = decode_u64le_header(&params.proof_bytes)?;
        if params.proof_bytes.len() != geometry.expected_proof_bytes {
            return Err(CtMerkleError::SliceProofByteLengthMismatch {
                expected_proof_bytes: geometry.expected_proof_bytes,
                actual_proof_bytes: params.proof_bytes.len(),
            });
        }
        if header_total_bytes != params.total_byte_length {
            return Err(CtMerkleError::SliceProofHeaderMismatch {
                expected_total_bytes: params.total_byte_length,
                header_total_bytes,
            });
        }

        let mut leaf_buffer = [0_u8; CT_MERKLE_LEAF_BYTES];
        let leading_len = params.leading_leaf_prefix_bytes.len();
        if let Some(dst) = leaf_buffer.get_mut(..leading_len) {
            dst.copy_from_slice(&params.leading_leaf_prefix_bytes);
        }

        let total_leaf_count = CtMerkleGeometry::total_leaf_count(params.total_byte_length);
        let mut verifier = Self {
            hasher,
            expected_root: params.expected_root,
            total_byte_length: params.total_byte_length,
            slice_start: params.slice_start,
            slice_byte_length: params.slice_byte_length,
            geometry,
            proof_bytes: params.proof_bytes,
            proof_cursor: CT_MERKLE_HEADER_BYTES,
            trailing_leaf_suffix_bytes: params.trailing_leaf_suffix_bytes,
            verify_stack: [EMPTY_VERIFY_FRAME; CT_MERKLE_MAX_STACK_DEPTH],
            verify_stack_len: 0,
            current_leaf_index: geometry.first_leaf_index,
            leaf_buffer,
            leaf_buffer_len: leading_len,
            verified_emit_start: leading_len,
            slice_bytes_received: 0,
        };
        verifier.push_verify_frame(VerifySubtreeFrame {
            first_leaf: 0,
            sub_leaves: total_leaf_count,
            is_root: true,
            expected_cv: *params.expected_root.as_bytes(),
        })?;
        verifier.advance_stack_to_current_leaf()?;
        Ok(verifier)
    }

    /// Streams untrusted candidate slice bytes, authenticating every completed interior `4 KiB`
    /// leaf in constant time against the `O(log N)` proof stack before releasing verified bytes.
    pub fn push_slice_chunk(
        &mut self,
        payload: CtMerkleStreamChunkPayload<'_>,
    ) -> CtMerkleVerifiedChunkReturn {
        if payload.chunk_bytes.is_empty() {
            return Ok(CtMerkleVerifiedChunk {
                verified_bytes: Vec::new(),
                verified_leaf_count: 0,
            });
        }
        let chunk_u64 = u64::try_from(payload.chunk_bytes.len()).unwrap_or(u64::MAX);
        let attempted = u64::from(self.slice_bytes_received).saturating_add(chunk_u64);
        if attempted > u64::from(self.slice_byte_length) {
            return Err(CtMerkleError::SliceChunkExceedsDeclaredLength {
                expected_slice_bytes: self.slice_byte_length,
                attempted_slice_bytes: attempted,
            });
        }
        let next_received = u32::try_from(attempted).map_err(|_| {
            CtMerkleError::SliceChunkExceedsDeclaredLength {
                expected_slice_bytes: self.slice_byte_length,
                attempted_slice_bytes: attempted,
            }
        })?;

        let mut verified_bytes = Vec::new();
        let mut verified_leaf_count: u32 = 0;
        let mut cursor: usize = 0;

        while cursor < payload.chunk_bytes.len() {
            let free_in_leaf = CT_MERKLE_LEAF_BYTES
                .checked_sub(self.leaf_buffer_len)
                .ok_or_else(|| self.auth_failed_error())?;
            let remaining = payload
                .chunk_bytes
                .len()
                .checked_sub(cursor)
                .ok_or_else(|| self.auth_failed_error())?;
            let take = free_in_leaf.min(remaining);
            if take == 0 {
                return Err(self.auth_failed_error());
            }
            let chunk_end = cursor
                .checked_add(take)
                .ok_or_else(|| self.auth_failed_error())?;
            let buf_end = self
                .leaf_buffer_len
                .checked_add(take)
                .ok_or_else(|| self.auth_failed_error())?;
            if let (Some(src), Some(dst)) = (
                payload.chunk_bytes.get(cursor..chunk_end),
                self.leaf_buffer.get_mut(self.leaf_buffer_len..buf_end),
            ) {
                dst.copy_from_slice(src);
            }
            self.leaf_buffer_len = buf_end;
            cursor = chunk_end;

            if self.leaf_buffer_len == CT_MERKLE_LEAF_BYTES
                && self.current_leaf_index < self.geometry.last_leaf_index
            {
                let frame = self.pop_verify_frame()?;
                if frame.sub_leaves != 1 || frame.first_leaf != self.current_leaf_index {
                    return Err(self.auth_failed_error());
                }
                let Some(actual_cv) = self.hasher.hash_leaf(
                    self.current_leaf_index,
                    frame.is_root,
                    self.total_byte_length,
                    &self.leaf_buffer,
                ) else {
                    return Err(self.auth_failed_error());
                };
                if !bool::from(actual_cv.ct_eq(&frame.expected_cv)) {
                    return Err(self.auth_failed_error());
                }
                if let Some(authenticated_slice) = self
                    .leaf_buffer
                    .get(self.verified_emit_start..CT_MERKLE_LEAF_BYTES)
                {
                    verified_bytes.extend_from_slice(authenticated_slice);
                }
                self.leaf_buffer.zeroize();
                self.leaf_buffer_len = 0;
                self.verified_emit_start = 0;
                self.current_leaf_index = self
                    .current_leaf_index
                    .checked_add(1)
                    .ok_or_else(|| self.auth_failed_error())?;
                verified_leaf_count = verified_leaf_count
                    .checked_add(1)
                    .ok_or_else(|| self.auth_failed_error())?;
                self.advance_stack_to_current_leaf()?;
            }
        }

        self.slice_bytes_received = next_received;
        Ok(CtMerkleVerifiedChunk {
            verified_bytes,
            verified_leaf_count,
        })
    }

    /// Completes and authenticates the final spanned leaf with `trailing_leaf_suffix_bytes`,
    /// verifies full proof and stack exhaustion, and releases any remaining verified slice bytes.
    pub fn finalize(mut self) -> CtMerkleFinalizedSliceVerificationReturn {
        if self.slice_bytes_received != self.slice_byte_length {
            return Err(CtMerkleError::SliceIncompleteAtFinalize {
                expected_slice_bytes: self.slice_byte_length,
                actual_slice_bytes: self.slice_bytes_received,
            });
        }
        if self.current_leaf_index != self.geometry.last_leaf_index {
            return Err(self.auth_failed_error());
        }

        let suffix_len = self.trailing_leaf_suffix_bytes.len();
        let final_buf_end = self
            .leaf_buffer_len
            .checked_add(suffix_len)
            .ok_or_else(|| self.auth_failed_error())?;
        let expected_final_usize = usize::try_from(self.geometry.final_leaf_byte_length)
            .map_err(|_| self.auth_failed_error())?;
        if final_buf_end != expected_final_usize {
            return Err(self.auth_failed_error());
        }
        let emit_end = self.leaf_buffer_len;
        if suffix_len > 0 {
            let Some(dst) = self.leaf_buffer.get_mut(emit_end..final_buf_end) else {
                return Err(self.auth_failed_error());
            };
            dst.copy_from_slice(&self.trailing_leaf_suffix_bytes);
            self.leaf_buffer_len = final_buf_end;
        }

        let frame = self.pop_verify_frame()?;
        if frame.sub_leaves != 1 || frame.first_leaf != self.current_leaf_index {
            return Err(self.auth_failed_error());
        }
        let Some(final_leaf_slice) = self.leaf_buffer.get(..self.leaf_buffer_len) else {
            return Err(self.auth_failed_error());
        };
        let Some(actual_cv) = self.hasher.hash_leaf(
            self.current_leaf_index,
            frame.is_root,
            self.total_byte_length,
            final_leaf_slice,
        ) else {
            return Err(self.auth_failed_error());
        };
        if !bool::from(actual_cv.ct_eq(&frame.expected_cv)) {
            return Err(self.auth_failed_error());
        }
        if self.verify_stack_len != 0 || self.proof_cursor != self.proof_bytes.len() {
            return Err(self.auth_failed_error());
        }

        let trailing_verified_bytes = self
            .leaf_buffer
            .get(self.verified_emit_start..emit_end)
            .ok_or_else(|| self.auth_failed_error())?
            .to_vec();

        Ok(CtMerkleFinalizedSliceVerification {
            trailing_verified_bytes,
            summary: CtMerkleVerifiedSliceSummary {
                root: self.expected_root,
                total_byte_length: self.total_byte_length,
                slice_start: self.slice_start,
                slice_byte_length: self.slice_byte_length,
                first_leaf_index: self.geometry.first_leaf_index,
                spanned_leaf_count: self.geometry.spanned_leaf_count,
                final_leaf_byte_length: self.geometry.final_leaf_byte_length,
            },
        })
    }
}

pub(super) fn execute_verify_slice(
    payload: CtMerkleVerifySlicePayload<'_>,
) -> ExecuteCtMerkleReturn {
    let mut verifier =
        CtMerkleStreamingSliceVerifier::try_new(CtMerkleStreamingSliceVerifierConstructorParams {
            compression_mode: payload.compression_mode,
            verification_secret: payload.verification_secret,
            expected_root: payload.expected_root,
            total_byte_length: payload.total_byte_length,
            slice_start: payload.slice_start,
            slice_byte_length: payload.slice_byte_length,
            proof_bytes: payload.proof_bytes.to_vec(),
            leading_leaf_prefix_bytes: payload.leading_leaf_prefix_bytes.to_vec(),
            trailing_leaf_suffix_bytes: payload.trailing_leaf_suffix_bytes.to_vec(),
        })?;

    let cap = usize::try_from(payload.slice_byte_length).unwrap_or(0);
    let mut verified_slice_bytes = Vec::with_capacity(cap);
    for chunk in payload.slice_chunks {
        let verified_chunk =
            verifier.push_slice_chunk(CtMerkleStreamChunkPayload { chunk_bytes: chunk })?;
        verified_slice_bytes.extend_from_slice(&verified_chunk.verified_bytes);
    }
    let finalized = verifier.finalize()?;
    verified_slice_bytes.extend_from_slice(&finalized.trailing_verified_bytes);

    Ok(ExecuteCtMerkleSuccessReturn::VerifiedSlice(
        CtMerkleVerifiedSliceResult {
            verified_slice_bytes,
            summary: finalized.summary,
        },
    ))
}
