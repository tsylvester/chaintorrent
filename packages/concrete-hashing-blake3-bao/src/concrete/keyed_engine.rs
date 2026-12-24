//! Private keyed-`BLAKE3` `1 KiB`-leaf left-balanced Bao binary-tree engine for Option C1
//! `PlaintextKeyed` commitments, slice extraction, slice verification, and custody auditing with
//! RAII key scrubbing and constant-time root verification for [`super`].

use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    LeafGeometryParams, MerkleRoot,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::declaration::BLAKE3_BAO_COMMITMENT_SCHEME_ID;
use crate::error::{Blake3BaoCustodyMismatchField, Blake3BaoErrorKind};

use super::bao_engine::{left_subtree_leaves, merkle_root_from_32};

const KEYED_LEAF_DOMAIN: &[u8] = b"chaintorrent.blake3_bao.keyed_leaf.v1";
const KEYED_PARENT_DOMAIN: &[u8] = b"chaintorrent.blake3_bao.keyed_parent.v1";
const BAO_HEADER_BYTES: usize = 8;

/// RAII 32-byte verification key scrubbed via `zeroize::Zeroize` on every exit path.
pub(super) struct ZeroizingKey32 {
    key: [u8; BLAKE3_BAO_CHAINING_VALUE_BYTES],
}

impl ZeroizingKey32 {
    pub(super) fn try_from_slice(bytes: &[u8]) -> Result<Self, Blake3BaoErrorKind> {
        if bytes.len() != BLAKE3_BAO_CHAINING_VALUE_BYTES {
            return Err(Blake3BaoErrorKind::KeyedVerificationSecretWidthMismatch {
                expected_bytes: BLAKE3_BAO_CHAINING_VALUE_BYTES,
                actual_bytes: bytes.len(),
            });
        }
        let mut key = [0_u8; BLAKE3_BAO_CHAINING_VALUE_BYTES];
        key.copy_from_slice(bytes);
        Ok(Self { key })
    }
}

impl Drop for ZeroizingKey32 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn keyed_leaf_cv(
    key: &ZeroizingKey32,
    leaf_index: u64,
    total_byte_length: u64,
    is_root: bool,
    leaf_bytes: &[u8],
) -> Option<[u8; 32]> {
    let leaf_len_u32 = u32::try_from(leaf_bytes.len()).ok()?;
    let mut hasher = blake3::Hasher::new_keyed(&key.key);
    hasher.update(KEYED_LEAF_DOMAIN);
    hasher.update(&[u8::from(is_root)]);
    hasher.update(&leaf_index.to_le_bytes());
    hasher.update(&total_byte_length.to_le_bytes());
    hasher.update(&leaf_len_u32.to_le_bytes());
    hasher.update(leaf_bytes);
    let digest = *hasher.finalize().as_bytes();
    hasher.zeroize();
    Some(digest)
}

fn keyed_parent_cv(
    key: &ZeroizingKey32,
    total_byte_length: u64,
    is_root: bool,
    left_cv: &[u8; 32],
    right_cv: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(&key.key);
    hasher.update(KEYED_PARENT_DOMAIN);
    hasher.update(&[u8::from(is_root)]);
    hasher.update(&total_byte_length.to_le_bytes());
    hasher.update(left_cv);
    hasher.update(right_cv);
    let digest = *hasher.finalize().as_bytes();
    hasher.zeroize();
    digest
}

fn build_keyed_subtree(
    key: &ZeroizingKey32,
    object_bytes: &[u8],
    total_byte_length: u64,
    base_leaf: u64,
    sub_leaves: u64,
    is_root: bool,
    outboard: &mut Vec<u8>,
) -> Option<[u8; 32]> {
    if sub_leaves == 1 {
        let start = usize::try_from(base_leaf)
            .ok()?
            .checked_mul(BLAKE3_BAO_1K_LEAF_BYTES)?;
        let end = start
            .checked_add(BLAKE3_BAO_1K_LEAF_BYTES)?
            .min(object_bytes.len());
        let leaf_slice = object_bytes.get(start..end)?;
        return keyed_leaf_cv(key, base_leaf, total_byte_length, is_root, leaf_slice);
    }
    let left_leaves = left_subtree_leaves(sub_leaves)?;
    let right_leaves = sub_leaves.checked_sub(left_leaves)?;
    let slot = outboard.len();
    let new_len = slot.checked_add(BLAKE3_BAO_PARENT_NODE_BYTES)?;
    outboard.resize(new_len, 0_u8);

    let left_cv = build_keyed_subtree(
        key,
        object_bytes,
        total_byte_length,
        base_leaf,
        left_leaves,
        false,
        outboard,
    )?;
    let right_cv = build_keyed_subtree(
        key,
        object_bytes,
        total_byte_length,
        base_leaf.checked_add(left_leaves)?,
        right_leaves,
        false,
        outboard,
    )?;

    let mid = slot.checked_add(BLAKE3_BAO_CHAINING_VALUE_BYTES)?;
    outboard.get_mut(slot..mid)?.copy_from_slice(&left_cv);
    outboard.get_mut(mid..new_len)?.copy_from_slice(&right_cv);
    Some(keyed_parent_cv(
        key,
        total_byte_length,
        is_root,
        &left_cv,
        &right_cv,
    ))
}

pub(super) fn keyed_commit_outboard(
    key: &ZeroizingKey32,
    object_bytes: &[u8],
) -> Result<(MerkleRoot, Vec<u8>), Blake3BaoErrorKind> {
    let total_byte_length = u64::try_from(object_bytes.len())
        .map_err(|_| Blake3BaoErrorKind::VerifiedSliceRootMismatch)?;
    let total_leaves = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length);
    let expected_len = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_outboard_byte_length(total_byte_length)
        .ok_or(Blake3BaoErrorKind::OutboardLengthMismatch {
            object_byte_length: total_byte_length,
            expected_outboard_bytes: usize::MAX,
            actual_outboard_bytes: 0,
        })?;
    let mut outboard = Vec::with_capacity(expected_len);
    outboard.extend_from_slice(&total_byte_length.to_le_bytes());

    let root_cv = build_keyed_subtree(
        key,
        object_bytes,
        total_byte_length,
        0,
        total_leaves,
        true,
        &mut outboard,
    )
    .ok_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch)?;

    let root = merkle_root_from_32(root_cv)?;
    Ok((root, outboard))
}

fn extract_spanned_nodes(
    outboard_tail: &[u8],
    cursor: &mut usize,
    sub_leaves: u64,
    rel_first: Option<u64>,
    rel_last: Option<u64>,
    proof_out: &mut Vec<u8>,
) -> Option<()> {
    if sub_leaves <= 1 {
        return Some(());
    }
    let end = cursor.checked_add(BLAKE3_BAO_PARENT_NODE_BYTES)?;
    let node = outboard_tail.get(*cursor..end)?;
    *cursor = end;

    let left_leaves = left_subtree_leaves(sub_leaves)?;
    let right_leaves = sub_leaves.checked_sub(left_leaves)?;
    if let (Some(rf), Some(rl)) = (rel_first, rel_last) {
        proof_out.extend_from_slice(node);
        let (lf, ll) = if rf < left_leaves {
            (Some(rf), Some(rl.min(left_leaves.checked_sub(1)?)))
        } else {
            (None, None)
        };
        let (rgf, rgl) = if rl >= left_leaves {
            (
                Some(rf.saturating_sub(left_leaves)),
                Some(rl.checked_sub(left_leaves)?),
            )
        } else {
            (None, None)
        };
        extract_spanned_nodes(outboard_tail, cursor, left_leaves, lf, ll, proof_out)?;
        extract_spanned_nodes(outboard_tail, cursor, right_leaves, rgf, rgl, proof_out)?;
    } else {
        extract_spanned_nodes(outboard_tail, cursor, left_leaves, None, None, proof_out)?;
        extract_spanned_nodes(outboard_tail, cursor, right_leaves, None, None, proof_out)?;
    }
    Some(())
}

pub(super) struct KeyedSliceExtractParams<'a> {
    pub(super) key: &'a ZeroizingKey32,
    pub(super) outboard_bytes: &'a [u8],
    pub(super) expected_root_32: [u8; 32],
    pub(super) total_byte_length: u64,
    pub(super) first_leaf: u64,
    pub(super) last_leaf: u64,
    pub(super) spanned_leaves: &'a [u8],
}

pub(super) fn keyed_extract_proof_and_verify(
    params: KeyedSliceExtractParams<'_>,
) -> Result<Vec<u8>, Blake3BaoErrorKind> {
    let header = params
        .outboard_bytes
        .get(..BAO_HEADER_BYTES)
        .ok_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch)?;
    let outboard_tail = params
        .outboard_bytes
        .get(BAO_HEADER_BYTES..)
        .ok_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch)?;
    let total_leaves = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(params.total_byte_length);

    let mut proof_bytes = Vec::from(header);
    let mut cursor = 0_usize;
    extract_spanned_nodes(
        outboard_tail,
        &mut cursor,
        total_leaves,
        Some(params.first_leaf),
        Some(params.last_leaf),
        &mut proof_bytes,
    )
    .ok_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch)?;
    if cursor != outboard_tail.len() {
        return Err(Blake3BaoErrorKind::VerifiedSliceRootMismatch);
    }

    keyed_verify_spanned_leaves(KeyedSliceVerifyParams {
        key: params.key,
        expected_root_32: params.expected_root_32,
        total_byte_length: params.total_byte_length,
        first_leaf: params.first_leaf,
        last_leaf: params.last_leaf,
        proof_bytes: &proof_bytes,
        spanned_leaves: params.spanned_leaves,
        for_custody: false,
    })?;

    Ok(proof_bytes)
}

struct KeyedVerifyCtx<'a> {
    key: &'a ZeroizingKey32,
    total_byte_length: u64,
    proof_tail: &'a [u8],
    spanned_leaves: &'a [u8],
}

struct KeyedVerifyCursors {
    proof: usize,
    leaf: usize,
}

fn verify_keyed_subtree(
    ctx: &KeyedVerifyCtx<'_>,
    base_leaf: u64,
    sub_leaves: u64,
    rel_first: u64,
    rel_last: u64,
    is_root: bool,
    cursors: &mut KeyedVerifyCursors,
) -> Option<[u8; 32]> {
    if sub_leaves == 1 {
        let expected_len_u32 =
            BLAKE3_BAO_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: ctx.total_byte_length,
                leaf_index: base_leaf,
            })?;
        let expected_len = usize::try_from(expected_len_u32).ok()?;
        let end = cursors.leaf.checked_add(expected_len)?;
        let leaf_slice = ctx.spanned_leaves.get(cursors.leaf..end)?;
        cursors.leaf = end;
        return keyed_leaf_cv(
            ctx.key,
            base_leaf,
            ctx.total_byte_length,
            is_root,
            leaf_slice,
        );
    }
    let node_end = cursors.proof.checked_add(BLAKE3_BAO_PARENT_NODE_BYTES)?;
    let node = ctx.proof_tail.get(cursors.proof..node_end)?;
    cursors.proof = node_end;

    let mut expected_left = [0_u8; BLAKE3_BAO_CHAINING_VALUE_BYTES];
    let mut expected_right = [0_u8; BLAKE3_BAO_CHAINING_VALUE_BYTES];
    expected_left.copy_from_slice(&node[..BLAKE3_BAO_CHAINING_VALUE_BYTES]);
    expected_right.copy_from_slice(&node[BLAKE3_BAO_CHAINING_VALUE_BYTES..]);

    let left_leaves = left_subtree_leaves(sub_leaves)?;
    let right_leaves = sub_leaves.checked_sub(left_leaves)?;
    if rel_first < left_leaves {
        let left_end = rel_last.min(left_leaves.checked_sub(1)?);
        let computed_left = verify_keyed_subtree(
            ctx,
            base_leaf,
            left_leaves,
            rel_first,
            left_end,
            false,
            cursors,
        )?;
        if !bool::from(computed_left.ct_eq(&expected_left)) {
            return None;
        }
    }
    if rel_last >= left_leaves {
        let right_first = rel_first.saturating_sub(left_leaves);
        let right_last = rel_last.checked_sub(left_leaves)?;
        let computed_right = verify_keyed_subtree(
            ctx,
            base_leaf.checked_add(left_leaves)?,
            right_leaves,
            right_first,
            right_last,
            false,
            cursors,
        )?;
        if !bool::from(computed_right.ct_eq(&expected_right)) {
            return None;
        }
    }
    Some(keyed_parent_cv(
        ctx.key,
        ctx.total_byte_length,
        is_root,
        &expected_left,
        &expected_right,
    ))
}

pub(super) struct KeyedSliceVerifyParams<'a> {
    pub(super) key: &'a ZeroizingKey32,
    pub(super) expected_root_32: [u8; 32],
    pub(super) total_byte_length: u64,
    pub(super) first_leaf: u64,
    pub(super) last_leaf: u64,
    pub(super) proof_bytes: &'a [u8],
    pub(super) spanned_leaves: &'a [u8],
    pub(super) for_custody: bool,
}

pub(super) fn keyed_verify_spanned_leaves(
    params: KeyedSliceVerifyParams<'_>,
) -> Result<(), Blake3BaoErrorKind> {
    let fail = || {
        if params.for_custody {
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafProof,
            }
        } else {
            Blake3BaoErrorKind::VerifiedSliceRootMismatch
        }
    };
    let header = params
        .proof_bytes
        .get(..BAO_HEADER_BYTES)
        .ok_or_else(fail)?;
    let expected_header = params.total_byte_length.to_le_bytes();
    if header != expected_header.as_slice() {
        return Err(fail());
    }
    let proof_tail = params
        .proof_bytes
        .get(BAO_HEADER_BYTES..)
        .ok_or_else(fail)?;
    let total_leaves = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(params.total_byte_length);

    let ctx = KeyedVerifyCtx {
        key: params.key,
        total_byte_length: params.total_byte_length,
        proof_tail,
        spanned_leaves: params.spanned_leaves,
    };
    let mut cursors = KeyedVerifyCursors { proof: 0, leaf: 0 };
    let computed_root = verify_keyed_subtree(
        &ctx,
        0,
        total_leaves,
        params.first_leaf,
        params.last_leaf,
        true,
        &mut cursors,
    )
    .ok_or_else(fail)?;

    if cursors.proof != proof_tail.len() || cursors.leaf != params.spanned_leaves.len() {
        return Err(fail());
    }
    if !bool::from(computed_root.ct_eq(&params.expected_root_32)) {
        return Err(fail());
    }
    Ok(())
}
