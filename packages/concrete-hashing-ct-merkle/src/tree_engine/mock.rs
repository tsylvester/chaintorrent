//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeRequestView, MerkleRootNarrowing,
    MerkleVerifiedSliceView, build_ct_merkle_512_root,
};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_LEAF_BYTES, CtMerkleSpongeMode,
    CtMerkleTreeCompressionMode,
};

use super::interface::{
    CtMerkleAnswerChallengePayload, CtMerkleAuditChallengePayload, CtMerkleBuildOutboardPayload,
    CtMerkleDigestBytes64Payload, CtMerkleDigestOutputTarget, CtMerkleExpandXofPayload,
    CtMerkleExtractSlicePayload, CtMerkleVerifyOutboardPayload, CtMerkleVerifySlicePayload,
    CtMerkleXofOutputTarget, ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
};

fn default_compression_mode(
    verification_secret: Option<&SecretWrapper>,
) -> CtMerkleTreeCompressionMode {
    if verification_secret.is_some() {
        CtMerkleTreeCompressionMode::KeyedKmac256_512
    } else {
        CtMerkleTreeCompressionMode::UnkeyedCshake256_512
    }
}

fn default_sponge_mode(domain_tag: &[u8]) -> CtMerkleSpongeMode {
    if domain_tag.is_empty() {
        CtMerkleSpongeMode::UncustomizedShake256
    } else {
        CtMerkleSpongeMode::DomainSeparatedCshake256
    }
}

/// Optional field overrides for [`build_execute_ct_merkle_tree_engine_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecuteCtMerkleTreeEngineDepsOverrides {}

/// Builds a valid fieldless [`ExecuteCtMerkleTreeEngineDeps`].
#[must_use]
pub(crate) fn build_execute_ct_merkle_tree_engine_deps(
    _overrides: ExecuteCtMerkleTreeEngineDepsOverrides,
) -> ExecuteCtMerkleTreeEngineDeps {
    ExecuteCtMerkleTreeEngineDeps {}
}

/// Optional field overrides for [`build_execute_ct_merkle_tree_engine_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExecuteCtMerkleTreeEngineParamsOverrides {}

/// Builds a valid fieldless [`ExecuteCtMerkleTreeEngineParams`].
#[must_use]
pub(crate) fn build_execute_ct_merkle_tree_engine_params(
    _overrides: ExecuteCtMerkleTreeEngineParamsOverrides,
) -> ExecuteCtMerkleTreeEngineParams {
    ExecuteCtMerkleTreeEngineParams {}
}

/// Optional field overrides for [`build_ct_merkle_build_outboard_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleBuildOutboardPayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
    /// Optional replacement `declared_total_bytes` (defaults to `object_bytes.len()`).
    pub(crate) declared_total_bytes: Option<u64>,
}

/// Builds a [`CtMerkleBuildOutboardPayload`] taking borrowed `verification_secret` and `object_bytes` ahead of
/// `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_build_outboard_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    object_bytes: &'a [u8],
    overrides: CtMerkleBuildOutboardPayloadOverrides,
) -> CtMerkleBuildOutboardPayload<'a> {
    CtMerkleBuildOutboardPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        declared_total_bytes: overrides
            .declared_total_bytes
            .unwrap_or_else(|| u64::try_from(object_bytes.len()).expect("slice length fits u64")),
        object_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_verify_outboard_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifyOutboardPayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
    /// Optional replacement `expected_root`.
    pub(crate) expected_root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length` (defaults to `object_bytes.len()`).
    pub(crate) total_byte_length: Option<u64>,
}

/// Builds a [`CtMerkleVerifyOutboardPayload`] taking borrowed `verification_secret`, `object_bytes`, and
/// `outboard_bytes` ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_verify_outboard_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    overrides: CtMerkleVerifyOutboardPayloadOverrides,
) -> CtMerkleVerifyOutboardPayload<'a> {
    CtMerkleVerifyOutboardPayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        expected_root: overrides.expected_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length: overrides
            .total_byte_length
            .unwrap_or_else(|| u64::try_from(object_bytes.len()).expect("slice length fits u64")),
        object_bytes,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_extract_slice_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleExtractSlicePayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
    /// Optional replacement `expected_root`.
    pub(crate) expected_root: Option<CtMerkle512Root>,
    /// Optional replacement `total_byte_length` (defaults to `object_bytes.len()`).
    pub(crate) total_byte_length: Option<u64>,
    /// Optional replacement `slice_start` (defaults to `0`).
    pub(crate) slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length` (defaults to `min(object_bytes.len(), CT_MERKLE_LEAF_BYTES)`).
    pub(crate) slice_byte_length: Option<u32>,
}

/// Builds a [`CtMerkleExtractSlicePayload`] taking borrowed `verification_secret`, `object_bytes`, and
/// `outboard_bytes` ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_extract_slice_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    overrides: CtMerkleExtractSlicePayloadOverrides,
) -> CtMerkleExtractSlicePayload<'a> {
    let default_slice_len =
        u32::try_from(object_bytes.len().min(CT_MERKLE_LEAF_BYTES)).expect("leaf width fits u32");
    CtMerkleExtractSlicePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        expected_root: overrides.expected_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        total_byte_length: overrides
            .total_byte_length
            .unwrap_or_else(|| u64::try_from(object_bytes.len()).expect("slice length fits u64")),
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(default_slice_len),
        object_bytes,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_verify_slice_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifySlicePayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
    /// Optional replacement `expected_root` (defaults to narrowed `slice_view.root` or canonical default root).
    pub(crate) expected_root: Option<CtMerkle512Root>,
    /// Optional replacement `expected_total_bytes` (defaults to `slice_view.total_byte_length`).
    pub(crate) expected_total_bytes: Option<u64>,
    /// Optional replacement `expected_slice_start` (defaults to `slice_view.slice_start`).
    pub(crate) expected_slice_start: Option<u64>,
    /// Optional replacement `expected_slice_byte_length` (defaults to `slice_view.slice_bytes.len()`).
    pub(crate) expected_slice_byte_length: Option<u32>,
}

/// Builds a [`CtMerkleVerifySlicePayload`] taking borrowed `verification_secret` and `slice_view` ahead of
/// `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_verify_slice_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    slice_view: &'a MerkleVerifiedSliceView,
    overrides: CtMerkleVerifySlicePayloadOverrides,
) -> CtMerkleVerifySlicePayload<'a> {
    let default_root = match slice_view.root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }
    };
    let default_slice_len = u32::try_from(slice_view.slice_bytes.len()).unwrap_or(u32::MAX);
    CtMerkleVerifySlicePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        expected_root: overrides.expected_root.unwrap_or(default_root),
        expected_total_bytes: overrides
            .expected_total_bytes
            .unwrap_or(slice_view.total_byte_length),
        expected_slice_start: overrides
            .expected_slice_start
            .unwrap_or(slice_view.slice_start),
        expected_slice_byte_length: overrides
            .expected_slice_byte_length
            .unwrap_or(default_slice_len),
        slice_view,
    }
}

/// Optional field overrides for [`build_ct_merkle_answer_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleAnswerChallengePayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
}

/// Builds a [`CtMerkleAnswerChallengePayload`] taking borrowed `verification_secret`, `request`, `object_bytes`,
/// and `outboard_bytes` ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_answer_challenge_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    request: &'a MerkleCustodyChallengeRequestView,
    object_bytes: &'a [u8],
    outboard_bytes: &'a [u8],
    overrides: CtMerkleAnswerChallengePayloadOverrides,
) -> CtMerkleAnswerChallengePayload<'a> {
    CtMerkleAnswerChallengePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        request,
        object_bytes,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_ct_merkle_audit_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleAuditChallengePayloadOverrides {
    /// Optional replacement [`CtMerkleTreeCompressionMode`].
    pub(crate) compression_mode: Option<CtMerkleTreeCompressionMode>,
}

/// Builds a [`CtMerkleAuditChallengePayload`] taking borrowed `verification_secret`, `request`, and `audit_packet`
/// ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_audit_challenge_payload<'a>(
    verification_secret: Option<&'a SecretWrapper>,
    request: &'a MerkleCustodyChallengeRequestView,
    audit_packet: &'a MerkleCustodyChallengeAuditPacketView,
    overrides: CtMerkleAuditChallengePayloadOverrides,
) -> CtMerkleAuditChallengePayload<'a> {
    CtMerkleAuditChallengePayload {
        compression_mode: overrides
            .compression_mode
            .unwrap_or_else(|| default_compression_mode(verification_secret)),
        verification_secret,
        request,
        audit_packet,
    }
}

/// Optional field overrides for [`build_ct_merkle_digest_bytes64_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleDigestBytes64PayloadOverrides {
    /// Optional replacement [`CtMerkleSpongeMode`].
    pub(crate) sponge_mode: Option<CtMerkleSpongeMode>,
    /// Optional replacement [`CtMerkleDigestOutputTarget`] (defaults to `PublicFixed`).
    pub(crate) output_target: Option<CtMerkleDigestOutputTarget>,
}

/// Builds a [`CtMerkleDigestBytes64Payload`] taking borrowed `domain_tag` and `input_bytes` ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_digest_bytes64_payload<'a>(
    domain_tag: &'a [u8],
    input_bytes: &'a [u8],
    overrides: CtMerkleDigestBytes64PayloadOverrides,
) -> CtMerkleDigestBytes64Payload<'a> {
    CtMerkleDigestBytes64Payload {
        sponge_mode: overrides
            .sponge_mode
            .unwrap_or_else(|| default_sponge_mode(domain_tag)),
        domain_tag,
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(CtMerkleDigestOutputTarget::PublicFixed),
    }
}

/// Optional field overrides for [`build_ct_merkle_expand_xof_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CtMerkleExpandXofPayloadOverrides {
    /// Optional replacement [`CtMerkleSpongeMode`].
    pub(crate) sponge_mode: Option<CtMerkleSpongeMode>,
    /// Optional replacement [`CtMerkleXofOutputTarget`] (defaults to `PublicStream { output_byte_length: 64 }`).
    pub(crate) output_target: Option<CtMerkleXofOutputTarget>,
}

/// Builds a [`CtMerkleExpandXofPayload`] taking borrowed `domain_tag` and `input_bytes` ahead of `overrides`.
#[must_use]
pub(crate) fn build_ct_merkle_expand_xof_payload<'a>(
    domain_tag: &'a [u8],
    input_bytes: &'a [u8],
    overrides: CtMerkleExpandXofPayloadOverrides,
) -> CtMerkleExpandXofPayload<'a> {
    CtMerkleExpandXofPayload {
        sponge_mode: overrides
            .sponge_mode
            .unwrap_or_else(|| default_sponge_mode(domain_tag)),
        domain_tag,
        input_bytes,
        output_target: overrides
            .output_target
            .unwrap_or(CtMerkleXofOutputTarget::PublicStream {
                output_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
            }),
    }
}
