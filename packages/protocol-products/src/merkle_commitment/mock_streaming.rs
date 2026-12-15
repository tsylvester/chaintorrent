//! Reusable `test-support` builders for [`MerkleOutboardProduct`], [`MerkleVerifiedSliceProduct`], and
//! [`MerkleCustodyChallengeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::MERKLE_U64LE_BYTES;

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams, MerkleCodecKind,
    MerkleRoot, PlaintextRootDisclosureMode, SliceGeometryParams,
};
use super::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleCustodyChallengeSuccessReturn,
    DecodeMerkleOutboardParams, DecodeMerkleOutboardSuccessReturn, DecodeMerkleVerifiedSliceParams,
    DecodeMerkleVerifiedSliceSuccessReturn, MerkleCustodyChallengeAuditPacketView,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView,
};
use super::mock::canonical_root_for_scheme;

const DEFAULT_ROOT_FILL: u8 = 0x5A;
const DEFAULT_OUTBOARD_FILL: u8 = 0x71;
const DEFAULT_SLICE_FILL: u8 = 0x42;
const DEFAULT_NONCE_FILL: u8 = 0x9E;

pub(super) fn synthesize_outboard_bytes(
    scheme_id: CommitmentSchemeId,
    total_byte_length: u64,
    fill_byte: u8,
) -> Vec<u8> {
    let expected = scheme_id
        .expected_outboard_byte_length(total_byte_length)
        .unwrap_or(MERKLE_U64LE_BYTES);
    let mut bytes = vec![fill_byte; expected];
    bytes[..MERKLE_U64LE_BYTES].copy_from_slice(&total_byte_length.to_le_bytes());
    bytes
}

pub(super) fn synthesize_slice_proof_bytes(
    scheme_id: CommitmentSchemeId,
    total_byte_length: u64,
    first_leaf_index: u64,
    last_leaf_index: u64,
    fill_byte: u8,
) -> Vec<u8> {
    let expected = scheme_id
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length,
            first_leaf_index,
            last_leaf_index,
        })
        .unwrap_or(MERKLE_U64LE_BYTES);
    let mut bytes = vec![fill_byte; expected];
    bytes[..MERKLE_U64LE_BYTES].copy_from_slice(&total_byte_length.to_le_bytes());
    bytes
}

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

/// Optional field overrides for [`build_merkle_outboard_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleOutboardViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `Option<PlaintextRootDisclosureMode>`.
    pub disclosure_mode: Option<Option<PlaintextRootDisclosureMode>>,
    /// Optional replacement [`MerkleRoot`].
    pub root: Option<MerkleRoot>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `outboard_bytes`.
    pub outboard_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`MerkleOutboardView`] with scheme-consistent root and pre-order outboard payload defaults.
pub fn build_merkle_outboard_view(overrides: MerkleOutboardViewOverrides) -> MerkleOutboardView {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let disclosure_mode = overrides
        .disclosure_mode
        .unwrap_or(Some(PlaintextRootDisclosureMode::Public));
    let root = overrides
        .root
        .unwrap_or_else(|| canonical_root_for_scheme(scheme_id, DEFAULT_ROOT_FILL));
    let total_byte_length = overrides.total_byte_length.unwrap_or(8_192);
    let outboard_bytes = overrides.outboard_bytes.unwrap_or_else(|| {
        synthesize_outboard_bytes(scheme_id, total_byte_length, DEFAULT_OUTBOARD_FILL)
    });
    MerkleOutboardView {
        scheme_id,
        disclosure_mode,
        root,
        total_byte_length,
        outboard_bytes,
    }
}

/// Optional field overrides for [`build_merkle_outboard_product_constructor_params`] and
/// [`build_merkle_outboard_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleOutboardProductConstructorParamsOverrides {
    /// Optional replacement [`MerkleOutboardForm`].
    pub form: Option<MerkleOutboardForm>,
    /// Optional replacement [`MerkleOutboardView`].
    pub view: Option<MerkleOutboardView>,
}

/// Builds a valid [`MerkleOutboardProductConstructorParams`] matching `form`.
pub fn build_merkle_outboard_product_constructor_params(
    overrides: MerkleOutboardProductConstructorParamsOverrides,
) -> MerkleOutboardProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        });
    let view = overrides.view.unwrap_or_else(|| {
        build_merkle_outboard_view(MerkleOutboardViewOverrides {
            scheme_id: Some(form.scheme_id()),
            disclosure_mode: Some(form.disclosure_mode()),
            root: None,
            total_byte_length: None,
            outboard_bytes: None,
        })
    });
    MerkleOutboardProductConstructorParams { form, view }
}

/// Builds a valid real [`MerkleOutboardProduct`] via [`MerkleOutboardProduct::try_new`].
pub fn build_merkle_outboard_product(
    overrides: MerkleOutboardProductConstructorParamsOverrides,
) -> MerkleOutboardProduct {
    MerkleOutboardProduct::try_new(build_merkle_outboard_product_constructor_params(overrides))
        .expect("built MerkleOutboardProductConstructorParams satisfy outboard product invariants")
}

/// Optional field overrides for [`build_decode_merkle_outboard_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleOutboardParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<MerkleOutboardForm>,
}

/// Builds [`DecodeMerkleOutboardParams`] with documented defaults.
pub fn build_decode_merkle_outboard_params(
    overrides: DecodeMerkleOutboardParamsOverrides,
) -> DecodeMerkleOutboardParams {
    DecodeMerkleOutboardParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
    }
}

/// Optional field overrides for [`build_decode_merkle_outboard_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeMerkleOutboardSuccessReturnOverrides {
    /// Optional replacement [`MerkleOutboardView`].
    pub view: Option<MerkleOutboardView>,
}

/// Builds [`DecodeMerkleOutboardSuccessReturn`] with documented defaults.
pub fn build_decode_merkle_outboard_success_return(
    overrides: DecodeMerkleOutboardSuccessReturnOverrides,
) -> DecodeMerkleOutboardSuccessReturn {
    DecodeMerkleOutboardSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_merkle_outboard_view(Default::default())),
    }
}

/// Optional field overrides for [`build_merkle_verified_slice_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleVerifiedSliceViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `Option<PlaintextRootDisclosureMode>`.
    pub disclosure_mode: Option<Option<PlaintextRootDisclosureMode>>,
    /// Optional replacement [`MerkleRoot`].
    pub root: Option<MerkleRoot>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `first_leaf_index`.
    pub first_leaf_index: Option<u64>,
    /// Optional replacement `spanned_leaf_count`.
    pub spanned_leaf_count: Option<u32>,
    /// Optional replacement `final_leaf_byte_length`.
    pub final_leaf_byte_length: Option<u32>,
    /// Optional replacement `proof_bytes`.
    pub proof_bytes: Option<Vec<u8>>,
    /// Optional replacement `slice_bytes`.
    pub slice_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`MerkleVerifiedSliceView`] with geometry-consistent leaf interval and proof defaults.
pub fn build_merkle_verified_slice_view(
    overrides: MerkleVerifiedSliceViewOverrides,
) -> MerkleVerifiedSliceView {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let disclosure_mode = overrides
        .disclosure_mode
        .unwrap_or(Some(PlaintextRootDisclosureMode::Public));
    let root = overrides
        .root
        .unwrap_or_else(|| canonical_root_for_scheme(scheme_id, DEFAULT_ROOT_FILL));
    let total_byte_length = overrides.total_byte_length.unwrap_or(16_384);
    let slice_start = overrides.slice_start.unwrap_or(0);
    let slice_bytes = overrides.slice_bytes.unwrap_or_else(|| {
        if total_byte_length == 0 {
            Vec::new()
        } else {
            let max_rem = usize::try_from(total_byte_length.saturating_sub(slice_start))
                .unwrap_or(scheme_id.leaf_byte_length());
            let len = scheme_id.leaf_byte_length().min(max_rem).max(1);
            vec![DEFAULT_SLICE_FILL; len]
        }
    });
    let leaf_bytes_u64 =
        u64::try_from(scheme_id.leaf_byte_length()).expect("leaf byte length fits in u64");
    let (calc_first, calc_last, calc_spanned) = if total_byte_length == 0 {
        (0_u64, 0_u64, 1_u32)
    } else if slice_bytes.is_empty() {
        let first = slice_start / leaf_bytes_u64;
        (first, first, 1_u32)
    } else {
        let slice_len_u64 = u64::try_from(slice_bytes.len()).expect("slice len fits in u64");
        let first = slice_start / leaf_bytes_u64;
        let last = slice_start.saturating_add(slice_len_u64).saturating_sub(1) / leaf_bytes_u64;
        let spanned = u32::try_from(last.saturating_sub(first).saturating_add(1)).unwrap_or(1);
        (first, last, spanned)
    };
    let first_leaf_index = overrides.first_leaf_index.unwrap_or(calc_first);
    let spanned_leaf_count = overrides.spanned_leaf_count.unwrap_or(calc_spanned);
    let final_leaf_byte_length = overrides.final_leaf_byte_length.unwrap_or_else(|| {
        scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length,
                leaf_index: calc_last,
            })
            .unwrap_or(0)
    });
    let proof_bytes = overrides.proof_bytes.unwrap_or_else(|| {
        synthesize_slice_proof_bytes(
            scheme_id,
            total_byte_length,
            calc_first,
            calc_last,
            DEFAULT_OUTBOARD_FILL,
        )
    });
    MerkleVerifiedSliceView {
        scheme_id,
        disclosure_mode,
        root,
        total_byte_length,
        slice_start,
        first_leaf_index,
        spanned_leaf_count,
        final_leaf_byte_length,
        proof_bytes,
        slice_bytes,
    }
}

/// Optional field overrides for [`build_merkle_verified_slice_product_constructor_params`] and
/// [`build_merkle_verified_slice_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleVerifiedSliceProductConstructorParamsOverrides {
    /// Optional replacement [`MerkleVerifiedSliceForm`].
    pub form: Option<MerkleVerifiedSliceForm>,
    /// Optional replacement [`MerkleVerifiedSliceView`].
    pub view: Option<MerkleVerifiedSliceView>,
}

/// Builds a valid [`MerkleVerifiedSliceProductConstructorParams`] matching `form`.
pub fn build_merkle_verified_slice_product_constructor_params(
    overrides: MerkleVerifiedSliceProductConstructorParamsOverrides,
) -> MerkleVerifiedSliceProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        });
    let view = overrides.view.unwrap_or_else(|| {
        build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
            scheme_id: Some(form.scheme_id()),
            disclosure_mode: Some(form.disclosure_mode()),
            ..Default::default()
        })
    });
    MerkleVerifiedSliceProductConstructorParams { form, view }
}

/// Builds a valid real [`MerkleVerifiedSliceProduct`] via [`MerkleVerifiedSliceProduct::try_new`].
pub fn build_merkle_verified_slice_product(
    overrides: MerkleVerifiedSliceProductConstructorParamsOverrides,
) -> MerkleVerifiedSliceProduct {
    MerkleVerifiedSliceProduct::try_new(build_merkle_verified_slice_product_constructor_params(
        overrides,
    ))
    .expect("built MerkleVerifiedSliceProductConstructorParams satisfy slice product invariants")
}

/// Optional field overrides for [`build_decode_merkle_verified_slice_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleVerifiedSliceParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<MerkleVerifiedSliceForm>,
}

/// Builds [`DecodeMerkleVerifiedSliceParams`] with documented defaults.
pub fn build_decode_merkle_verified_slice_params(
    overrides: DecodeMerkleVerifiedSliceParamsOverrides,
) -> DecodeMerkleVerifiedSliceParams {
    DecodeMerkleVerifiedSliceParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    }
}

/// Optional field overrides for [`build_decode_merkle_verified_slice_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeMerkleVerifiedSliceSuccessReturnOverrides {
    /// Optional replacement [`MerkleVerifiedSliceView`].
    pub view: Option<MerkleVerifiedSliceView>,
}

/// Builds [`DecodeMerkleVerifiedSliceSuccessReturn`] with documented defaults.
pub fn build_decode_merkle_verified_slice_success_return(
    overrides: DecodeMerkleVerifiedSliceSuccessReturnOverrides,
) -> DecodeMerkleVerifiedSliceSuccessReturn {
    DecodeMerkleVerifiedSliceSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_merkle_verified_slice_view(Default::default())),
    }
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
