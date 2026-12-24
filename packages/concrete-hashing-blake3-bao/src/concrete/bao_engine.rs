//! Private unkeyed `bao` (`0.13.1`) Merkle engine confining `bao::encode::outboard`,
//! `bao::encode::SliceExtractor`, `bao::decode::SliceDecoder`, and `bao::Hash` with deterministic
//! pre-order parent-node/leaf splitting and re-interleaving for [`super`].

use std::io::{Cursor, ErrorKind, Read};

use hashing_port::declaration::HashingDeclarationError;
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    LeafGeometryParams, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use subtle::ConstantTimeEq;

use crate::declaration::BLAKE3_BAO_COMMITMENT_SCHEME_ID;
use crate::error::{
    Blake3BaoCustodyMismatchField, Blake3BaoEngineFailureCategory, Blake3BaoEngineStage,
    Blake3BaoErrorKind,
};

const BAO_HEADER_BYTES: usize = 8;

pub(super) fn canonical_root_32(root: &MerkleRoot) -> Result<[u8; 32], Blake3BaoErrorKind> {
    let bytes = root.as_bytes();
    let expected_tail = [0_u8; 32];
    if !bool::from(bytes[BLAKE3_BAO_CHAINING_VALUE_BYTES..].ct_eq(&expected_tail)) {
        return Err(Blake3BaoErrorKind::NonCanonicalRootPadding {
            expected_zero_tail_bytes: BLAKE3_BAO_CHAINING_VALUE_BYTES,
        });
    }
    let mut active = [0_u8; BLAKE3_BAO_CHAINING_VALUE_BYTES];
    active.copy_from_slice(&bytes[..BLAKE3_BAO_CHAINING_VALUE_BYTES]);
    Ok(active)
}

pub(super) fn merkle_root_from_32(hash_32: [u8; 32]) -> Result<MerkleRoot, Blake3BaoErrorKind> {
    let mut padded = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    padded[..BLAKE3_BAO_CHAINING_VALUE_BYTES].copy_from_slice(&hash_32);
    MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: BLAKE3_BAO_COMMITMENT_SCHEME_ID,
        bytes: padded,
    })
    .map_err(|err| {
        Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::MerkleCommitment(err))
    })
}

pub(super) fn unkeyed_commit_outboard(
    payload_bytes: &[u8],
) -> Result<(MerkleRoot, Vec<u8>), Blake3BaoErrorKind> {
    let (outboard_bytes, hash) = bao::encode::outboard(payload_bytes);
    let root = merkle_root_from_32(*hash.as_bytes())?;
    Ok((root, outboard_bytes))
}

pub(super) fn left_subtree_leaves(sub_leaves: u64) -> Option<u64> {
    let minus_one = sub_leaves.checked_sub(1)?;
    let shift = 63_u32.checked_sub(minus_one.leading_zeros())?;
    1_u64.checked_shl(shift)
}

struct SplitContext<'a> {
    total_byte_length: u64,
    stream: &'a [u8],
}

struct SplitState {
    cursor: usize,
    proof_out: Vec<u8>,
    leaves_out: Vec<u8>,
}

fn split_bao_walk(
    ctx: &SplitContext<'_>,
    state: &mut SplitState,
    base_leaf: u64,
    sub_leaves: u64,
    rel_first: u64,
    rel_last: u64,
) -> Option<()> {
    if sub_leaves == 1 {
        let leaf_len_u32 =
            BLAKE3_BAO_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: ctx.total_byte_length,
                leaf_index: base_leaf,
            })?;
        let leaf_len = usize::try_from(leaf_len_u32).ok()?;
        let end = state.cursor.checked_add(leaf_len)?;
        let leaf_slice = ctx.stream.get(state.cursor..end)?;
        state.leaves_out.extend_from_slice(leaf_slice);
        state.cursor = end;
        return Some(());
    }
    let node_end = state.cursor.checked_add(BLAKE3_BAO_PARENT_NODE_BYTES)?;
    let node = ctx.stream.get(state.cursor..node_end)?;
    state.proof_out.extend_from_slice(node);
    state.cursor = node_end;

    let left_leaves = left_subtree_leaves(sub_leaves)?;
    if rel_first < left_leaves {
        let left_end = rel_last.min(left_leaves.checked_sub(1)?);
        split_bao_walk(ctx, state, base_leaf, left_leaves, rel_first, left_end)?;
    }
    if rel_last >= left_leaves {
        let right_leaves = sub_leaves.checked_sub(left_leaves)?;
        let right_first = rel_first.saturating_sub(left_leaves);
        let right_last = rel_last.checked_sub(left_leaves)?;
        split_bao_walk(
            ctx,
            state,
            base_leaf.checked_add(left_leaves)?,
            right_leaves,
            right_first,
            right_last,
        )?;
    }
    Some(())
}

fn split_bao_slice_stream(
    total_byte_length: u64,
    first_leaf: u64,
    last_leaf: u64,
    stream: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let header = stream.get(..BAO_HEADER_BYTES)?;
    let mut state = SplitState {
        cursor: BAO_HEADER_BYTES,
        proof_out: Vec::from(header),
        leaves_out: Vec::new(),
    };
    let total_leaves = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length);
    let ctx = SplitContext {
        total_byte_length,
        stream,
    };
    split_bao_walk(&ctx, &mut state, 0, total_leaves, first_leaf, last_leaf)?;
    if state.cursor != stream.len() {
        return None;
    }
    Some((state.proof_out, state.leaves_out))
}

struct InterleaveContext<'a> {
    total_byte_length: u64,
    proof_bytes: &'a [u8],
    leaves_bytes: &'a [u8],
}

struct InterleaveState {
    proof_cursor: usize,
    leaves_cursor: usize,
    stream_out: Vec<u8>,
}

fn reinterleave_bao_walk(
    ctx: &InterleaveContext<'_>,
    state: &mut InterleaveState,
    base_leaf: u64,
    sub_leaves: u64,
    rel_first: u64,
    rel_last: u64,
) -> Option<()> {
    if sub_leaves == 1 {
        let leaf_len_u32 =
            BLAKE3_BAO_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: ctx.total_byte_length,
                leaf_index: base_leaf,
            })?;
        let leaf_len = usize::try_from(leaf_len_u32).ok()?;
        let end = state.leaves_cursor.checked_add(leaf_len)?;
        let leaf_slice = ctx.leaves_bytes.get(state.leaves_cursor..end)?;
        state.stream_out.extend_from_slice(leaf_slice);
        state.leaves_cursor = end;
        return Some(());
    }
    let node_end = state
        .proof_cursor
        .checked_add(BLAKE3_BAO_PARENT_NODE_BYTES)?;
    let node = ctx.proof_bytes.get(state.proof_cursor..node_end)?;
    state.stream_out.extend_from_slice(node);
    state.proof_cursor = node_end;

    let left_leaves = left_subtree_leaves(sub_leaves)?;
    if rel_first < left_leaves {
        let left_end = rel_last.min(left_leaves.checked_sub(1)?);
        reinterleave_bao_walk(ctx, state, base_leaf, left_leaves, rel_first, left_end)?;
    }
    if rel_last >= left_leaves {
        let right_leaves = sub_leaves.checked_sub(left_leaves)?;
        let right_first = rel_first.saturating_sub(left_leaves);
        let right_last = rel_last.checked_sub(left_leaves)?;
        reinterleave_bao_walk(
            ctx,
            state,
            base_leaf.checked_add(left_leaves)?,
            right_leaves,
            right_first,
            right_last,
        )?;
    }
    Some(())
}

fn reinterleave_bao_slice_stream(
    total_byte_length: u64,
    first_leaf: u64,
    last_leaf: u64,
    proof_bytes: &[u8],
    leaves_bytes: &[u8],
) -> Option<Vec<u8>> {
    let header = proof_bytes.get(..BAO_HEADER_BYTES)?;
    let capacity = proof_bytes.len().checked_add(leaves_bytes.len())?;
    let mut stream_out = Vec::with_capacity(capacity);
    stream_out.extend_from_slice(header);
    let mut state = InterleaveState {
        proof_cursor: BAO_HEADER_BYTES,
        leaves_cursor: 0,
        stream_out,
    };
    let total_leaves = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length);
    let ctx = InterleaveContext {
        total_byte_length,
        proof_bytes,
        leaves_bytes,
    };
    reinterleave_bao_walk(&ctx, &mut state, 0, total_leaves, first_leaf, last_leaf)?;
    if state.proof_cursor != proof_bytes.len() || state.leaves_cursor != leaves_bytes.len() {
        return None;
    }
    Some(state.stream_out)
}

pub(super) struct UnkeyedSliceExtractParams<'a> {
    pub(super) object_bytes: &'a [u8],
    pub(super) outboard_bytes: &'a [u8],
    pub(super) expected_root_32: [u8; 32],
    pub(super) total_byte_length: u64,
    pub(super) first_leaf: u64,
    pub(super) last_leaf: u64,
    pub(super) expected_spanned_leaves: &'a [u8],
}

pub(super) fn unkeyed_extract_proof_and_verify(
    params: UnkeyedSliceExtractParams<'_>,
) -> Result<Vec<u8>, Blake3BaoErrorKind> {
    let leaf_width_u64 = u64::try_from(BLAKE3_BAO_1K_LEAF_BYTES).unwrap_or(1_024);
    let aligned_start =
        params
            .first_leaf
            .checked_mul(leaf_width_u64)
            .ok_or(Blake3BaoErrorKind::BaoEngine {
                stage: Blake3BaoEngineStage::SliceExtract,
                category: Blake3BaoEngineFailureCategory::InvalidInputRange,
            })?;
    let spanned_len_u64 = u64::try_from(params.expected_spanned_leaves.len()).map_err(|_| {
        Blake3BaoErrorKind::BaoEngine {
            stage: Blake3BaoEngineStage::SliceExtract,
            category: Blake3BaoEngineFailureCategory::InvalidInputRange,
        }
    })?;

    let mut extractor = bao::encode::SliceExtractor::new_outboard(
        Cursor::new(params.object_bytes),
        Cursor::new(params.outboard_bytes),
        aligned_start,
        spanned_len_u64,
    );
    let mut interleaved = Vec::new();
    extractor
        .read_to_end(&mut interleaved)
        .map_err(|err| Blake3BaoErrorKind::BaoEngine {
            stage: Blake3BaoEngineStage::SliceExtract,
            category: Blake3BaoEngineFailureCategory::from_io_error_kind(err.kind()),
        })?;

    let (proof_bytes, extracted_leaves) = split_bao_slice_stream(
        params.total_byte_length,
        params.first_leaf,
        params.last_leaf,
        &interleaved,
    )
    .ok_or(Blake3BaoErrorKind::BaoEngine {
        stage: Blake3BaoEngineStage::SliceExtract,
        category: Blake3BaoEngineFailureCategory::InvalidProofData,
    })?;

    if extracted_leaves.as_slice() != params.expected_spanned_leaves {
        return Err(Blake3BaoErrorKind::VerifiedSliceRootMismatch);
    }

    unkeyed_verify_spanned_leaves(UnkeyedSliceVerifyParams {
        expected_root_32: params.expected_root_32,
        total_byte_length: params.total_byte_length,
        first_leaf: params.first_leaf,
        last_leaf: params.last_leaf,
        proof_bytes: &proof_bytes,
        spanned_leaves: params.expected_spanned_leaves,
        for_custody: false,
    })?;

    Ok(proof_bytes)
}

pub(super) struct UnkeyedSliceVerifyParams<'a> {
    pub(super) expected_root_32: [u8; 32],
    pub(super) total_byte_length: u64,
    pub(super) first_leaf: u64,
    pub(super) last_leaf: u64,
    pub(super) proof_bytes: &'a [u8],
    pub(super) spanned_leaves: &'a [u8],
    pub(super) for_custody: bool,
}

pub(super) fn unkeyed_verify_spanned_leaves(
    params: UnkeyedSliceVerifyParams<'_>,
) -> Result<(), Blake3BaoErrorKind> {
    let stage = if params.for_custody {
        Blake3BaoEngineStage::CustodyVerify
    } else {
        Blake3BaoEngineStage::SliceDecode
    };
    let proof_fail_err = || {
        if params.for_custody {
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafProof,
            }
        } else {
            Blake3BaoErrorKind::VerifiedSliceRootMismatch
        }
    };

    let leaf_width_u64 = u64::try_from(BLAKE3_BAO_1K_LEAF_BYTES).unwrap_or(1_024);
    let aligned_start =
        params
            .first_leaf
            .checked_mul(leaf_width_u64)
            .ok_or(Blake3BaoErrorKind::BaoEngine {
                stage,
                category: Blake3BaoEngineFailureCategory::InvalidInputRange,
            })?;
    let spanned_len_u64 =
        u64::try_from(params.spanned_leaves.len()).map_err(|_| Blake3BaoErrorKind::BaoEngine {
            stage,
            category: Blake3BaoEngineFailureCategory::InvalidInputRange,
        })?;

    let interleaved = reinterleave_bao_slice_stream(
        params.total_byte_length,
        params.first_leaf,
        params.last_leaf,
        params.proof_bytes,
        params.spanned_leaves,
    )
    .ok_or_else(proof_fail_err)?;

    let expected_hash = bao::Hash::from(params.expected_root_32);
    let mut decoder = bao::decode::SliceDecoder::new(
        Cursor::new(interleaved.as_slice()),
        &expected_hash,
        aligned_start,
        spanned_len_u64,
    );
    let mut decoded = Vec::with_capacity(params.spanned_leaves.len());
    decoder.read_to_end(&mut decoded).map_err(|err| {
        if err.kind() == ErrorKind::InvalidData {
            proof_fail_err()
        } else {
            Blake3BaoErrorKind::BaoEngine {
                stage,
                category: Blake3BaoEngineFailureCategory::from_io_error_kind(err.kind()),
            }
        }
    })?;

    if decoded.as_slice() != params.spanned_leaves {
        return Err(proof_fail_err());
    }
    Ok(())
}
