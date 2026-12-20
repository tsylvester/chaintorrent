//! Output-record `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MerkleCustodyChallengeAuditPacketViewOverrides, MerkleOutboardViewOverrides,
    MerkleVerifiedSliceViewOverrides, build_ct_merkle_512_root,
    build_merkle_custody_challenge_audit_packet_view, build_merkle_outboard_view,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CHALLENGE_NONCE_BYTES,
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_LEAF_BYTES,
};

use super::interface::{
    CtMerkleAuditedChallengeSummary, CtMerkleBuiltOutboard, CtMerkleDigestBytes64Output,
    CtMerkleExpandXofOutput, CtMerkleExtractedSlice, CtMerkleVerifiedOutboardSummary,
    CtMerkleVerifiedSliceSummary, ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload, ExecuteCtMerkleTreeEngineReturn,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};

const DEFAULT_NONCE_FILL: u8 = 0x9E;
const DEFAULT_DIGEST_FILL: u8 = 0x5A;

/// Optional field overrides for [`build_ct_merkle_built_outboard`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleBuiltOutboardOverrides {
    /// Optional replacement `root`.
    pub(crate) root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length`.
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `total_leaf_count`.
    pub(crate) total_leaf_count: Option<u64>,
    /// Optional replacement `outboard_bytes`.
    pub(crate) outboard_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`CtMerkleBuiltOutboard`] with geometry-consistent defaults.
#[must_use]
pub(crate) fn build_ct_merkle_built_outboard(
    overrides: CtMerkleBuiltOutboardOverrides,
) -> CtMerkleBuiltOutboard {
    let total_byte_length = overrides.total_byte_length.unwrap_or(8_192);
    let default_outboard = build_merkle_outboard_view(MerkleOutboardViewOverrides {
        scheme_id: Some(CT_MERKLE_COMMITMENT_SCHEME_ID),
        total_byte_length: Some(total_byte_length),
        ..Default::default()
    });
    CtMerkleBuiltOutboard {
        root: overrides.root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length,
        total_leaf_count: overrides
            .total_leaf_count
            .unwrap_or_else(|| CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length)),
        outboard_bytes: overrides
            .outboard_bytes
            .unwrap_or(default_outboard.outboard_bytes),
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_outboard_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifiedOutboardSummaryOverrides {
    /// Optional replacement `root`.
    pub(crate) root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length`.
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `total_leaf_count`.
    pub(crate) total_leaf_count: Option<u64>,
    /// Optional replacement `verified_parent_nodes`.
    pub(crate) verified_parent_nodes: Option<u64>,
}

/// Builds a valid [`CtMerkleVerifiedOutboardSummary`] with geometry-consistent defaults.
#[must_use]
pub(crate) fn build_ct_merkle_verified_outboard_summary(
    overrides: CtMerkleVerifiedOutboardSummaryOverrides,
) -> CtMerkleVerifiedOutboardSummary {
    let total_byte_length = overrides.total_byte_length.unwrap_or(8_192);
    let total_leaf_count = overrides
        .total_leaf_count
        .unwrap_or_else(|| CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length));
    CtMerkleVerifiedOutboardSummary {
        root: overrides.root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length,
        total_leaf_count,
        verified_parent_nodes: overrides
            .verified_parent_nodes
            .unwrap_or_else(|| total_leaf_count.saturating_sub(1)),
    }
}

/// Optional field overrides for [`build_ct_merkle_extracted_slice`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleExtractedSliceOverrides {
    /// Optional replacement `root`.
    pub(crate) root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length`.
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub(crate) slice_start: Option<u64>,
    /// Optional replacement `first_leaf_index`.
    pub(crate) first_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub(crate) spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub(crate) final_leaf_byte_length: Option<u32>,
    /// Optional replacement `proof_bytes`.
    pub(crate) proof_bytes: Option<Vec<u8>>,
    /// Optional replacement `slice_bytes`.
    pub(crate) slice_bytes: Option<Vec<u8>>,
    /// Optional replacement `leading_leaf_prefix_bytes`.
    pub(crate) leading_leaf_prefix_bytes: Option<Vec<u8>>,
    /// Optional replacement `trailing_leaf_suffix_bytes`.
    pub(crate) trailing_leaf_suffix_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`CtMerkleExtractedSlice`] with geometry-consistent defaults.
#[must_use]
pub(crate) fn build_ct_merkle_extracted_slice(
    overrides: CtMerkleExtractedSliceOverrides,
) -> CtMerkleExtractedSlice {
    let view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        scheme_id: Some(CT_MERKLE_COMMITMENT_SCHEME_ID),
        total_byte_length: overrides.total_byte_length,
        slice_start: overrides.slice_start,
        first_leaf_index: overrides.first_leaf_index,
        spanned_leaf_count: overrides.spanned_leaf_count,
        final_leaf_byte_length: overrides.final_leaf_byte_length,
        proof_bytes: overrides.proof_bytes,
        slice_bytes: overrides.slice_bytes,
        leading_leaf_prefix_bytes: overrides.leading_leaf_prefix_bytes,
        trailing_leaf_suffix_bytes: overrides.trailing_leaf_suffix_bytes,
        ..Default::default()
    });
    CtMerkleExtractedSlice {
        root: overrides.root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length: view.total_byte_length,
        slice_start: view.slice_start,
        first_leaf_index: view.first_leaf_index,
        spanned_leaf_count: view.spanned_leaf_count,
        final_leaf_byte_length: view.final_leaf_byte_length,
        proof_bytes: view.proof_bytes,
        slice_bytes: view.slice_bytes,
        leading_leaf_prefix_bytes: view.leading_leaf_prefix_bytes,
        trailing_leaf_suffix_bytes: view.trailing_leaf_suffix_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_verified_slice_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifiedSliceSummaryOverrides {
    /// Optional replacement `root`.
    pub(crate) root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length`.
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub(crate) slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub(crate) slice_byte_length: Option<u32>,
    /// Optional replacement `first_leaf_index`.
    pub(crate) first_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub(crate) spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub(crate) final_leaf_byte_length: Option<u32>,
}

/// Builds a valid [`CtMerkleVerifiedSliceSummary`] with geometry-consistent defaults.
#[must_use]
pub(crate) fn build_ct_merkle_verified_slice_summary(
    overrides: CtMerkleVerifiedSliceSummaryOverrides,
) -> CtMerkleVerifiedSliceSummary {
    let default_leaf_bytes = u32::try_from(CT_MERKLE_LEAF_BYTES).expect("leaf width fits u32");
    CtMerkleVerifiedSliceSummary {
        root: overrides.root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length: overrides.total_byte_length.unwrap_or(16_384),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(default_leaf_bytes),
        first_leaf_index: overrides.first_leaf_index.unwrap_or(0),
        spanned_leaf_count: overrides.spanned_leaf_count.unwrap_or(1),
        final_leaf_byte_length: overrides
            .final_leaf_byte_length
            .unwrap_or(default_leaf_bytes),
    }
}

/// Optional field overrides for [`build_ct_merkle_audited_challenge_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleAuditedChallengeSummaryOverrides {
    /// Optional replacement `target_root`.
    pub(crate) target_root: Option<CtMerkle512Root>,
    /// Optional replacement `challenge_nonce`.
    pub(crate) challenge_nonce: Option<[u8; CT_MERKLE_CHALLENGE_NONCE_BYTES]>,
    /// Optional replacement `total_byte_length`.
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `challenged_leaf_index`.
    pub(crate) challenged_leaf_index: Option<u64>,
    /// Optional replacement `verified_leaf_bytes`.
    pub(crate) verified_leaf_bytes: Option<u32>,
    /// Optional replacement `verified_path_bytes`.
    pub(crate) verified_path_bytes: Option<usize>,
}

/// Builds a valid [`CtMerkleAuditedChallengeSummary`] with geometry-consistent defaults.
#[must_use]
pub(crate) fn build_ct_merkle_audited_challenge_summary(
    overrides: CtMerkleAuditedChallengeSummaryOverrides,
) -> CtMerkleAuditedChallengeSummary {
    let default_leaf_bytes = u32::try_from(CT_MERKLE_LEAF_BYTES).expect("leaf width fits u32");
    CtMerkleAuditedChallengeSummary {
        target_root: overrides.target_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        challenge_nonce: overrides
            .challenge_nonce
            .unwrap_or([DEFAULT_NONCE_FILL; CT_MERKLE_CHALLENGE_NONCE_BYTES]),
        total_byte_length: overrides.total_byte_length.unwrap_or(16_384),
        challenged_leaf_index: overrides.challenged_leaf_index.unwrap_or(0),
        verified_leaf_bytes: overrides.verified_leaf_bytes.unwrap_or(default_leaf_bytes),
        verified_path_bytes: overrides.verified_path_bytes.unwrap_or(8 + 2 * 128),
    }
}

/// Standalone function mock implementing [`super::interface::ExecuteCtMerkleTreeEngineFn`] with identical signature and zero
/// extra parameters, returning the built default [`ExecuteCtMerkleTreeEngineSuccessReturn`] arm matching `payload`.
pub(crate) fn mock_execute_ct_merkle_tree_engine(
    _deps: &ExecuteCtMerkleTreeEngineDeps,
    _params: ExecuteCtMerkleTreeEngineParams,
    payload: ExecuteCtMerkleTreeEnginePayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    let outcome = match payload {
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(build_ct_merkle_built_outboard(
                CtMerkleBuiltOutboardOverrides::default(),
            ))
        }
        ExecuteCtMerkleTreeEnginePayload::VerifyOutboard(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(
                build_ct_merkle_verified_outboard_summary(
                    CtMerkleVerifiedOutboardSummaryOverrides::default(),
                ),
            )
        }
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(build_ct_merkle_extracted_slice(
                CtMerkleExtractedSliceOverrides::default(),
            ))
        }
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(
                build_ct_merkle_verified_slice_summary(
                    CtMerkleVerifiedSliceSummaryOverrides::default(),
                ),
            )
        }
        ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        scheme_id: Some(CT_MERKLE_COMMITMENT_SCHEME_ID),
                        ..Default::default()
                    },
                ),
            )
        }
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(
                build_ct_merkle_audited_challenge_summary(
                    CtMerkleAuditedChallengeSummaryOverrides::default(),
                ),
            )
        }
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
                CtMerkleDigestBytes64Output::PublicFixed(
                    [DEFAULT_DIGEST_FILL; CT_MERKLE_CHAINING_VALUE_BYTES],
                ),
            )
        }
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(_) => {
            ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
                CtMerkleExpandXofOutput::PublicStream(vec![
                    DEFAULT_DIGEST_FILL;
                    CT_MERKLE_CHAINING_VALUE_BYTES
                ]),
            )
        }
    };
    Ok(outcome)
}
