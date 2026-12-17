//! Left-balanced binary Bao Merkle tree hashing, pre-order outboard construction, slice-proof extraction and
//! verification, and single-leaf custody-path helpers for [`super::test_reference_port_streaming`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, LeafGeometryParams, MERKLE_ROOT_BYTE_LENGTH, MerkleObjectRole, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootView, PlaintextRootDisclosureMode,
};

use super::test_reference_port::kmac_stream_64;

pub(super) fn make_bao_key(
    scheme_id: CommitmentSchemeId,
    _role: MerkleObjectRole,
    _disclosure_mode: Option<PlaintextRootDisclosureMode>,
    verification_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut key = vec![scheme_id.wire_code(), u8::from(verification_key.is_some())];
    if let Some(vk) = verification_key {
        key.extend_from_slice(vk);
    }
    key
}

fn hash_bao_leaf(
    scheme_id: CommitmentSchemeId,
    key: &[u8],
    leaf_index: u64,
    is_root: bool,
    leaf_bytes: &[u8],
) -> Vec<u8> {
    let cv_len = scheme_id.chaining_value_byte_length();
    let mut transcript = Vec::with_capacity(9 + leaf_bytes.len());
    transcript.push(u8::from(is_root));
    transcript.extend_from_slice(&leaf_index.to_le_bytes());
    transcript.extend_from_slice(leaf_bytes);
    let mut raw = kmac_stream_64(key, b"ct.ref.bao.leaf.v1", &transcript);
    if is_root && raw[..cv_len].iter().all(|&b| b == 0) {
        raw[0] = 0x01;
    }
    raw[..cv_len].to_vec()
}

fn hash_bao_parent(
    scheme_id: CommitmentSchemeId,
    key: &[u8],
    is_root: bool,
    left_cv: &[u8],
    right_cv: &[u8],
) -> Vec<u8> {
    let cv_len = scheme_id.chaining_value_byte_length();
    let mut transcript = Vec::with_capacity(1 + left_cv.len() + right_cv.len());
    transcript.push(u8::from(is_root));
    transcript.extend_from_slice(left_cv);
    transcript.extend_from_slice(right_cv);
    let mut raw = kmac_stream_64(key, b"ct.ref.bao.parent.v1", &transcript);
    if is_root && raw[..cv_len].iter().all(|&b| b == 0) {
        raw[0] = 0x01;
    }
    raw[..cv_len].to_vec()
}

pub(super) fn cv_to_merkle_root(scheme_id: CommitmentSchemeId, root_cv: &[u8]) -> MerkleRoot {
    let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    bytes[..root_cv.len()].copy_from_slice(root_cv);
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .expect("non-zero canonical root chaining value")
}

fn build_bao_subtree(
    scheme_id: CommitmentSchemeId,
    key: &[u8],
    object_bytes: &[u8],
    base_leaf: u64,
    sub_leaves: u64,
    is_root: bool,
    outboard_nodes: &mut Vec<u8>,
) -> Vec<u8> {
    let leaf_width = scheme_id.leaf_byte_length();
    if sub_leaves == 1 {
        let start = usize::try_from(base_leaf)
            .expect("leaf index fits usize")
            .saturating_mul(leaf_width);
        let end = (start + leaf_width).min(object_bytes.len());
        let slice = if start <= object_bytes.len() {
            &object_bytes[start..end]
        } else {
            &[]
        };
        return hash_bao_leaf(scheme_id, key, base_leaf, is_root, slice);
    }
    let shift = 63_u32 - (sub_leaves - 1).leading_zeros();
    let left_leaves = 1_u64 << shift;
    let slot = outboard_nodes.len();
    let parent_bytes = scheme_id.parent_node_byte_length();
    outboard_nodes.resize(slot + parent_bytes, 0_u8);
    let left_cv = build_bao_subtree(
        scheme_id,
        key,
        object_bytes,
        base_leaf,
        left_leaves,
        false,
        outboard_nodes,
    );
    let right_cv = build_bao_subtree(
        scheme_id,
        key,
        object_bytes,
        base_leaf + left_leaves,
        sub_leaves - left_leaves,
        false,
        outboard_nodes,
    );
    let cv_len = scheme_id.chaining_value_byte_length();
    outboard_nodes[slot..slot + cv_len].copy_from_slice(&left_cv);
    outboard_nodes[slot + cv_len..slot + parent_bytes].copy_from_slice(&right_cv);
    hash_bao_parent(scheme_id, key, is_root, &left_cv, &right_cv)
}

pub(super) fn compute_bao_root_and_outboard(
    scheme_id: CommitmentSchemeId,
    role: MerkleObjectRole,
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
    verification_key: Option<&[u8]>,
    object_bytes: &[u8],
) -> (MerkleRoot, Vec<u8>) {
    let key = make_bao_key(scheme_id, role, disclosure_mode, verification_key);
    let total = u64::try_from(object_bytes.len()).expect("len fits u64");
    let leaf_count = scheme_id.total_leaf_count(total);
    let mut outboard = total.to_le_bytes().to_vec();
    let root_cv = build_bao_subtree(
        scheme_id,
        &key,
        object_bytes,
        0,
        leaf_count,
        true,
        &mut outboard,
    );
    (cv_to_merkle_root(scheme_id, &root_cv), outboard)
}

pub(super) fn extract_spanned_nodes(
    parent_bytes: usize,
    outboard_tail: &[u8],
    cursor: &mut usize,
    sub_leaves: u64,
    rel_first: Option<u64>,
    rel_last: Option<u64>,
    proof_out: &mut Vec<u8>,
) -> bool {
    if sub_leaves <= 1 {
        return true;
    }
    let Some(node) = outboard_tail.get(*cursor..*cursor + parent_bytes) else {
        return false;
    };
    *cursor += parent_bytes;
    let shift = 63_u32 - (sub_leaves - 1).leading_zeros();
    let left_leaves = 1_u64 << shift;
    if let (Some(rf), Some(rl)) = (rel_first, rel_last) {
        proof_out.extend_from_slice(node);
        let (lf, ll) = if rf < left_leaves {
            (Some(rf), Some(rl.min(left_leaves - 1)))
        } else {
            (None, None)
        };
        let (rgf, rgl) = if rl >= left_leaves {
            (Some(rf.saturating_sub(left_leaves)), Some(rl - left_leaves))
        } else {
            (None, None)
        };
        extract_spanned_nodes(
            parent_bytes,
            outboard_tail,
            cursor,
            left_leaves,
            lf,
            ll,
            proof_out,
        ) && extract_spanned_nodes(
            parent_bytes,
            outboard_tail,
            cursor,
            sub_leaves - left_leaves,
            rgf,
            rgl,
            proof_out,
        )
    } else {
        extract_spanned_nodes(
            parent_bytes,
            outboard_tail,
            cursor,
            left_leaves,
            None,
            None,
            proof_out,
        ) && extract_spanned_nodes(
            parent_bytes,
            outboard_tail,
            cursor,
            sub_leaves - left_leaves,
            None,
            None,
            proof_out,
        )
    }
}

pub(super) struct VerifySubtreeCtx<'a> {
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) key: &'a [u8],
    pub(super) total_byte_length: u64,
    pub(super) proof_tail: &'a [u8],
    pub(super) slice_bytes: &'a [u8],
}

pub(super) fn verify_spanned_subtree(
    ctx: &VerifySubtreeCtx<'_>,
    base_leaf: u64,
    sub_leaves: u64,
    rel_first: u64,
    rel_last: u64,
    is_root: bool,
    cursors: &mut (usize, usize),
) -> Option<Vec<u8>> {
    if sub_leaves == 1 {
        let expected_len_u32 = ctx
            .scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: ctx.total_byte_length,
                leaf_index: base_leaf,
            })?;
        let expected_len = usize::try_from(expected_len_u32).ok()?;
        let leaf_data = ctx.slice_bytes.get(cursors.1..cursors.1 + expected_len)?;
        cursors.1 += expected_len;
        return Some(hash_bao_leaf(
            ctx.scheme_id,
            ctx.key,
            base_leaf,
            is_root,
            leaf_data,
        ));
    }
    let parent_bytes = ctx.scheme_id.parent_node_byte_length();
    let cv_len = ctx.scheme_id.chaining_value_byte_length();
    let node = ctx.proof_tail.get(cursors.0..cursors.0 + parent_bytes)?;
    cursors.0 += parent_bytes;
    let expected_left_cv = &node[..cv_len];
    let expected_right_cv = &node[cv_len..parent_bytes];
    let shift = 63_u32 - (sub_leaves - 1).leading_zeros();
    let left_leaves = 1_u64 << shift;
    if rel_first < left_leaves {
        let left_end = rel_last.min(left_leaves - 1);
        let computed_left = verify_spanned_subtree(
            ctx,
            base_leaf,
            left_leaves,
            rel_first,
            left_end,
            false,
            cursors,
        )?;
        if computed_left.as_slice() != expected_left_cv {
            return None;
        }
    }
    if rel_last >= left_leaves {
        let right_start = rel_first.saturating_sub(left_leaves);
        let right_end = rel_last - left_leaves;
        let computed_right = verify_spanned_subtree(
            ctx,
            base_leaf + left_leaves,
            sub_leaves - left_leaves,
            right_start,
            right_end,
            false,
            cursors,
        )?;
        if computed_right.as_slice() != expected_right_cv {
            return None;
        }
    }
    Some(hash_bao_parent(
        ctx.scheme_id,
        ctx.key,
        is_root,
        expected_left_cv,
        expected_right_cv,
    ))
}

pub(super) fn verify_single_leaf_path(
    scheme_id: CommitmentSchemeId,
    key: &[u8],
    total_byte_length: u64,
    challenged_leaf_index: u64,
    leaf_bytes: &[u8],
    merkle_path_bytes: &[u8],
) -> Option<MerkleRoot> {
    let total_leaves = scheme_id.total_leaf_count(total_byte_length);
    if challenged_leaf_index >= total_leaves || merkle_path_bytes.len() < 8 {
        return None;
    }
    let mut steps: Vec<(bool, Vec<u8>, Vec<u8>)> = Vec::new();
    let parent_bytes = scheme_id.parent_node_byte_length();
    let cv_len = scheme_id.chaining_value_byte_length();
    let mut rem_leaves = total_leaves;
    let mut rel_idx = challenged_leaf_index;
    let mut cursor = 8_usize;
    while rem_leaves > 1 {
        let node = merkle_path_bytes.get(cursor..cursor + parent_bytes)?;
        cursor += parent_bytes;
        let shift = 63_u32 - (rem_leaves - 1).leading_zeros();
        let left_leaves = 1_u64 << shift;
        let go_left = rel_idx < left_leaves;
        steps.push((
            go_left,
            node[..cv_len].to_vec(),
            node[cv_len..parent_bytes].to_vec(),
        ));
        if go_left {
            rem_leaves = left_leaves;
        } else {
            rel_idx -= left_leaves;
            rem_leaves -= left_leaves;
        }
    }
    if cursor != merkle_path_bytes.len() {
        return None;
    }
    let mut current_cv = hash_bao_leaf(
        scheme_id,
        key,
        challenged_leaf_index,
        steps.is_empty(),
        leaf_bytes,
    );
    for (rev_idx, (went_left, left_cv, right_cv)) in steps.iter().rev().enumerate() {
        if *went_left && current_cv != *left_cv {
            return None;
        }
        if !*went_left && current_cv != *right_cv {
            return None;
        }
        let is_root = rev_idx + 1 == steps.len();
        current_cv = hash_bao_parent(scheme_id, key, is_root, left_cv, right_cv);
    }
    Some(cv_to_merkle_root(scheme_id, &current_cv))
}

pub(super) fn extract_single_leaf_path_from_outboard(
    parent_bytes: usize,
    outboard_tail: &[u8],
    cursor: &mut usize,
    sub_leaves: u64,
    target_rel_idx: Option<u64>,
    path_out: &mut Vec<u8>,
) -> bool {
    if sub_leaves <= 1 {
        return true;
    }
    let Some(node) = outboard_tail.get(*cursor..*cursor + parent_bytes) else {
        return false;
    };
    *cursor += parent_bytes;
    let shift = 63_u32 - (sub_leaves - 1).leading_zeros();
    let left_leaves = 1_u64 << shift;
    if let Some(rel) = target_rel_idx {
        path_out.extend_from_slice(node);
        let (left_target, right_target) = if rel < left_leaves {
            (Some(rel), None)
        } else {
            (None, Some(rel - left_leaves))
        };
        extract_single_leaf_path_from_outboard(
            parent_bytes,
            outboard_tail,
            cursor,
            left_leaves,
            left_target,
            path_out,
        ) && extract_single_leaf_path_from_outboard(
            parent_bytes,
            outboard_tail,
            cursor,
            sub_leaves - left_leaves,
            right_target,
            path_out,
        )
    } else {
        extract_single_leaf_path_from_outboard(
            parent_bytes,
            outboard_tail,
            cursor,
            left_leaves,
            None,
            path_out,
        ) && extract_single_leaf_path_from_outboard(
            parent_bytes,
            outboard_tail,
            cursor,
            sub_leaves - left_leaves,
            None,
            path_out,
        )
    }
}

pub(super) fn root_from_merkle_root_view(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}
