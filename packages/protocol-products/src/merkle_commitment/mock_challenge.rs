//! Reusable `test-support` builders for [`MerkleCustodyChallengeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::MERKLE_U64LE_BYTES;

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams, MerkleCodecKind,
    MerkleRoot,
};
use super::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleCustodyChallengeSuccessReturn,
    MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView,
};
use super::mock::canonical_root_for_scheme;

const DEFAULT_ROOT_FILL: u8 = 0x5A;
const DEFAULT_OUTBOARD_FILL: u8 = 0x71;
const DEFAULT_SLICE_FILL: u8 = 0x42;
const DEFAULT_NONCE_FILL: u8 = 0x9E;

pub(super) fn synthesize_single_leaf_path_bytes(
    scheme_id: CommitmentSchemeId,
    total_byte_length: u64,
    leaf_index: u64,
    fill_byte: u8,
) -> Vec<u8> {
    let expected = scheme_id
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index,
        })
        .unwrap_or(MERKLE_U64LE_BYTES);
    let mut bytes = vec![fill_byte; expected];
    bytes[..MERKLE_U64LE_BYTES].copy_from_slice(&total_byte_length.to_le_bytes());
    bytes
}

/// Optional field overrides for [`build_merkle_custody_challenge_request_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleCustodyChallengeRequestViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `32`-byte `challenge_nonce`.
    pub challenge_nonce: Option<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `challenged_leaf_index`.
    pub challenged_leaf_index: Option<u64>,
    /// Optional replacement `expected_leaf_byte_length`.
    pub expected_leaf_byte_length: Option<u32>,
}

/// Builds a valid [`MerkleCustodyChallengeRequestView`] with scheme-consistent leaf geometry defaults.
pub fn build_merkle_custody_challenge_request_view(
    overrides: MerkleCustodyChallengeRequestViewOverrides,
) -> MerkleCustodyChallengeRequestView {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let challenge_nonce = overrides
        .challenge_nonce
        .unwrap_or([DEFAULT_NONCE_FILL; CUSTODY_CHALLENGE_NONCE_BYTES]);
    let target_root = overrides
        .target_root
        .unwrap_or_else(|| canonical_root_for_scheme(scheme_id, DEFAULT_ROOT_FILL));
    let total_byte_length = overrides.total_byte_length.unwrap_or(16_384);
    let challenged_leaf_index = overrides.challenged_leaf_index.unwrap_or(0);
    let expected_leaf_byte_length = overrides.expected_leaf_byte_length.unwrap_or_else(|| {
        scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length,
                leaf_index: challenged_leaf_index,
            })
            .unwrap_or(0)
    });
    MerkleCustodyChallengeRequestView {
        scheme_id,
        challenge_nonce,
        target_root,
        total_byte_length,
        challenged_leaf_index,
        expected_leaf_byte_length,
    }
}

/// Optional field overrides for [`build_merkle_custody_challenge_audit_packet_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleCustodyChallengeAuditPacketViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `32`-byte `challenge_nonce`.
    pub challenge_nonce: Option<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `challenged_leaf_index`.
    pub challenged_leaf_index: Option<u64>,
    /// Optional replacement `leaf_bytes`.
    pub leaf_bytes: Option<Vec<u8>>,
    /// Optional replacement `merkle_path_bytes`.
    pub merkle_path_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`MerkleCustodyChallengeAuditPacketView`] with exact Bao leaf and root-to-leaf path defaults.
pub fn build_merkle_custody_challenge_audit_packet_view(
    overrides: MerkleCustodyChallengeAuditPacketViewOverrides,
) -> MerkleCustodyChallengeAuditPacketView {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let challenge_nonce = overrides
        .challenge_nonce
        .unwrap_or([DEFAULT_NONCE_FILL; CUSTODY_CHALLENGE_NONCE_BYTES]);
    let target_root = overrides
        .target_root
        .unwrap_or_else(|| canonical_root_for_scheme(scheme_id, DEFAULT_ROOT_FILL));
    let total_byte_length = overrides.total_byte_length.unwrap_or(16_384);
    let challenged_leaf_index = overrides.challenged_leaf_index.unwrap_or(0);
    let leaf_bytes = overrides.leaf_bytes.unwrap_or_else(|| {
        let len_u32 = scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length,
                leaf_index: challenged_leaf_index,
            })
            .unwrap_or(0);
        let len = usize::try_from(len_u32).expect("u32 leaf length fits in usize");
        vec![DEFAULT_SLICE_FILL; len]
    });
    let merkle_path_bytes = overrides.merkle_path_bytes.unwrap_or_else(|| {
        synthesize_single_leaf_path_bytes(
            scheme_id,
            total_byte_length,
            challenged_leaf_index,
            DEFAULT_OUTBOARD_FILL,
        )
    });
    MerkleCustodyChallengeAuditPacketView {
        scheme_id,
        challenge_nonce,
        target_root,
        total_byte_length,
        challenged_leaf_index,
        leaf_bytes,
        merkle_path_bytes,
    }
}

/// Optional field overrides for [`build_merkle_custody_challenge_product_constructor_params`] and
/// [`build_merkle_custody_challenge_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleCustodyChallengeProductConstructorParamsOverrides {
    /// Optional replacement [`MerkleCustodyChallengeForm`].
    pub form: Option<MerkleCustodyChallengeForm>,
    /// Optional replacement [`MerkleCustodyChallengeView`].
    pub view: Option<MerkleCustodyChallengeView>,
}

/// Builds a valid [`MerkleCustodyChallengeProductConstructorParams`] matching `form`.
pub fn build_merkle_custody_challenge_product_constructor_params(
    overrides: MerkleCustodyChallengeProductConstructorParamsOverrides,
) -> MerkleCustodyChallengeProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        });
    let view = overrides.view.unwrap_or_else(|| match form {
        MerkleCustodyChallengeForm::Request { scheme_id, .. } => {
            MerkleCustodyChallengeView::Request(build_merkle_custody_challenge_request_view(
                MerkleCustodyChallengeRequestViewOverrides {
                    scheme_id: Some(scheme_id),
                    ..Default::default()
                },
            ))
        }
        MerkleCustodyChallengeForm::AuditPacket { scheme_id, .. } => {
            MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        scheme_id: Some(scheme_id),
                        ..Default::default()
                    },
                ),
            )
        }
    });
    MerkleCustodyChallengeProductConstructorParams { form, view }
}

/// Builds a valid real [`MerkleCustodyChallengeProduct`] via [`MerkleCustodyChallengeProduct::try_new`].
pub fn build_merkle_custody_challenge_product(
    overrides: MerkleCustodyChallengeProductConstructorParamsOverrides,
) -> MerkleCustodyChallengeProduct {
    MerkleCustodyChallengeProduct::try_new(
        build_merkle_custody_challenge_product_constructor_params(overrides),
    )
    .expect("built MerkleCustodyChallengeProductConstructorParams satisfy challenge invariants")
}

/// Optional field overrides for [`build_decode_merkle_custody_challenge_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleCustodyChallengeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<MerkleCustodyChallengeForm>,
}

/// Builds [`DecodeMerkleCustodyChallengeParams`] taking `expected_request` ahead of `overrides`.
pub fn build_decode_merkle_custody_challenge_params<'a>(
    expected_request: Option<&'a MerkleCustodyChallengeProduct>,
    overrides: DecodeMerkleCustodyChallengeParamsOverrides,
) -> DecodeMerkleCustodyChallengeParams<'a> {
    let default_form = if expected_request.is_some() {
        MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    } else {
        MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    };
    DecodeMerkleCustodyChallengeParams {
        accepted_form: overrides.accepted_form.unwrap_or(default_form),
        expected_request,
    }
}

/// Optional field overrides for [`build_decode_merkle_custody_challenge_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeMerkleCustodyChallengeSuccessReturnOverrides {
    /// Optional replacement [`MerkleCustodyChallengeView`].
    pub view: Option<MerkleCustodyChallengeView>,
}

/// Builds [`DecodeMerkleCustodyChallengeSuccessReturn`] with documented defaults.
pub fn build_decode_merkle_custody_challenge_success_return(
    overrides: DecodeMerkleCustodyChallengeSuccessReturnOverrides,
) -> DecodeMerkleCustodyChallengeSuccessReturn {
    DecodeMerkleCustodyChallengeSuccessReturn {
        view: overrides.view.unwrap_or_else(|| {
            MerkleCustodyChallengeView::Request(build_merkle_custody_challenge_request_view(
                Default::default(),
            ))
        }),
    }
}
