//! Reusable `test-support` builders for [`VerifiedTransportPiece`], [`ValidateVerifiedPieceBatchParams`], and [`TransportLocatorTranslationProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, MerkleRoot, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceView,
};
use protocol_products::piece_geometry::{
    DecodePieceGeometryReceiptParams, PieceIndex, PieceIndexConstructorParamsOverrides,
    ResolvePieceSpanParams, build_piece_index,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorView,
};

use super::interface::{TransportLocatorTranslationForm, TransportObjectTargetForm};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationProduct, TransportLocatorTranslationView,
    ValidateSwarmObjectTargetParams, ValidateTransportLocatorTranslationParams,
    ValidateVerifiedPieceBatchParams, ValidateVerifiedTransportPieceParams, VerifiedTransportPiece,
    VerifiedTransportPieceConstructorParams, VerifiedTransportPieceView,
};
use super::mock::{
    DEFAULT_SLICE_FILL_BYTE, SwarmObjectTargetOverrides, build_locator_for_target,
    build_slice_for_target_window, build_swarm_object_target,
    build_transport_locator_translation_form,
};

pub(super) fn build_slices_for_piece_span(
    target: &SwarmObjectTarget,
    piece_byte_offset: u64,
    piece_byte_length: usize,
    desired_slice_count: usize,
    fill_byte: u8,
) -> Vec<MerkleVerifiedSliceProduct> {
    let min_slices = piece_byte_length
        .div_ceil(protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES)
        .max(1);
    let max_slices = piece_byte_length
        .min(super::interface::MAX_VERIFIED_SLICES_PER_PIECE)
        .max(min_slices);
    let slice_count = desired_slice_count.clamp(min_slices, max_slices);
    let base_len = piece_byte_length / slice_count;
    let remainder = piece_byte_length % slice_count;
    let mut slices = Vec::with_capacity(slice_count);
    let mut running_offset = piece_byte_offset;
    for idx in 0..slice_count {
        let chunk_len = if idx < remainder {
            base_len + 1
        } else {
            base_len
        };
        let slice_fill = fill_byte.wrapping_add(u8::try_from(idx).unwrap_or(0));
        slices.push(build_slice_for_target_window(
            target,
            running_offset,
            chunk_len,
            slice_fill,
        ));
        running_offset += u64::try_from(chunk_len).expect("chunk length fits u64");
    }
    slices
}

/// Optional field overrides for [`build_verified_transport_piece_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedTransportPieceConstructorParamsOverrides {
    /// Optional replacement `expected_target_form`.
    pub expected_target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`PieceIndex`].
    pub piece_index: Option<PieceIndex>,
    /// Optional replacement `Vec<MerkleVerifiedSliceProduct>`.
    pub verified_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
}

/// Builds valid [`VerifiedTransportPieceConstructorParams`].
pub fn build_verified_transport_piece_constructor_params(
    overrides: VerifiedTransportPieceConstructorParamsOverrides,
) -> VerifiedTransportPieceConstructorParams {
    let target = match (&overrides.target, overrides.expected_target_form) {
        (Some(target), _) => target.clone(),
        (None, Some(expected_form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(expected_form),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let expected_target_form = overrides
        .expected_target_form
        .unwrap_or_else(|| target.form());
    let piece_index = overrides.piece_index.unwrap_or_else(|| {
        build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) })
    });
    let verified_slices = overrides.verified_slices.unwrap_or_else(|| {
        let geometry = target
            .piece_geometry_product()
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: target.form().geometry_form,
            })
            .expect("target piece geometry decodes cleanly")
            .geometry;
        let span = geometry
            .resolve_piece(ResolvePieceSpanParams { piece_index })
            .expect("default piece_index lies within target piece_count");
        let offset_u64 = u64::try_from(span.byte_offset).expect("target byte offset fits u64");
        let len_usize = usize::try_from(span.byte_length).expect("piece byte length fits usize");
        build_slices_for_piece_span(&target, offset_u64, len_usize, 1, DEFAULT_SLICE_FILL_BYTE)
    });
    VerifiedTransportPieceConstructorParams {
        expected_target_form,
        target,
        piece_index,
        verified_slices,
    }
}

/// Optional field overrides for [`build_verified_transport_piece`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedTransportPieceOverrides {
    /// Optional replacement `expected_target_form`.
    pub expected_target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`PieceIndex`].
    pub piece_index: Option<PieceIndex>,
    /// Optional replacement `Vec<MerkleVerifiedSliceProduct>`.
    pub verified_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
}

/// Builds a valid real [`VerifiedTransportPiece`] via [`VerifiedTransportPiece::try_new`].
pub fn build_verified_transport_piece(
    overrides: VerifiedTransportPieceOverrides,
) -> VerifiedTransportPiece {
    VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
        VerifiedTransportPieceConstructorParamsOverrides {
            expected_target_form: overrides.expected_target_form,
            target: overrides.target,
            piece_index: overrides.piece_index,
            verified_slices: overrides.verified_slices,
        },
    ))
    .expect(
        "built VerifiedTransportPieceConstructorParams satisfy VerifiedTransportPiece invariants",
    )
}

/// Optional field overrides for [`build_validate_verified_transport_piece_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedTransportPieceParamsOverrides {
    /// Optional replacement `expected_target_form`.
    pub expected_target_form: Option<TransportObjectTargetForm>,
}

/// Builds [`ValidateVerifiedTransportPieceParams`] borrowing handed `target` ahead of `overrides`.
pub fn build_validate_verified_transport_piece_params<'a>(
    target: &'a SwarmObjectTarget,
    overrides: ValidateVerifiedTransportPieceParamsOverrides,
) -> ValidateVerifiedTransportPieceParams<'a> {
    ValidateVerifiedTransportPieceParams {
        target,
        expected_target_form: overrides
            .expected_target_form
            .unwrap_or_else(|| target.form()),
    }
}

/// Optional field overrides for [`build_verified_transport_piece_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedTransportPieceViewOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`MerkleRoot`].
    pub object_root: Option<MerkleRoot>,
    /// Optional replacement [`PieceIndex`].
    pub piece_index: Option<PieceIndex>,
    /// Optional replacement `piece_byte_offset`.
    pub piece_byte_offset: Option<u64>,
    /// Optional replacement `piece_byte_length`.
    pub piece_byte_length: Option<u32>,
    /// Optional replacement `Vec<MerkleVerifiedSliceView>`.
    pub decoded_slices: Option<Vec<MerkleVerifiedSliceView>>,
}

/// Builds a valid [`VerifiedTransportPieceView`].
pub fn build_verified_transport_piece_view(
    overrides: VerifiedTransportPieceViewOverrides,
) -> VerifiedTransportPieceView {
    let default_piece = build_verified_transport_piece(Default::default());
    let default_slices: Vec<MerkleVerifiedSliceView> = default_piece
        .verified_slices()
        .iter()
        .map(|slice| {
            slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: default_piece.target_form().merkle_verified_slice_form(),
                })
                .expect("default piece slice decodes cleanly")
                .view
        })
        .collect();
    VerifiedTransportPieceView {
        target_form: overrides
            .target_form
            .unwrap_or_else(|| default_piece.target_form()),
        object_root: overrides
            .object_root
            .unwrap_or_else(|| default_piece.object_root()),
        piece_index: overrides
            .piece_index
            .unwrap_or_else(|| default_piece.piece_index()),
        piece_byte_offset: overrides
            .piece_byte_offset
            .unwrap_or_else(|| default_piece.piece_byte_offset()),
        piece_byte_length: overrides
            .piece_byte_length
            .unwrap_or_else(|| default_piece.piece_byte_length()),
        decoded_slices: overrides.decoded_slices.unwrap_or(default_slices),
    }
}

/// Optional field overrides for [`build_validate_verified_piece_batch_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedPieceBatchParamsOverrides {
    /// Optional replacement `expected_target_form`.
    pub expected_target_form: Option<TransportObjectTargetForm>,
}

/// Builds [`ValidateVerifiedPieceBatchParams`] borrowing handed `target` ahead of `overrides`.
pub fn build_validate_verified_piece_batch_params<'a>(
    target: &'a SwarmObjectTarget,
    overrides: ValidateVerifiedPieceBatchParamsOverrides,
) -> ValidateVerifiedPieceBatchParams<'a> {
    ValidateVerifiedPieceBatchParams {
        target,
        expected_target_form: overrides
            .expected_target_form
            .unwrap_or_else(|| target.form()),
    }
}

/// Optional field overrides for [`build_transport_locator_translation_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportLocatorTranslationConstructorParamsOverrides {
    /// Optional replacement [`TransportLocatorTranslationForm`].
    pub form: Option<TransportLocatorTranslationForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`SwarmLocatorProduct`].
    pub locator: Option<SwarmLocatorProduct>,
}

/// Builds valid [`TransportLocatorTranslationConstructorParams`].
pub fn build_transport_locator_translation_constructor_params(
    overrides: TransportLocatorTranslationConstructorParamsOverrides,
) -> TransportLocatorTranslationConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides.form.unwrap_or(TransportLocatorTranslationForm {
        target_form: target.form(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    });
    let locator = overrides.locator.unwrap_or_else(|| {
        build_locator_for_target(&target, form.locator_kind, form.swarm_codec_kind, 0x3A)
    });
    TransportLocatorTranslationConstructorParams {
        form,
        target,
        locator,
    }
}

/// Optional field overrides for [`build_transport_locator_translation_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportLocatorTranslationProductOverrides {
    /// Optional replacement [`TransportLocatorTranslationForm`].
    pub form: Option<TransportLocatorTranslationForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`SwarmLocatorProduct`].
    pub locator: Option<SwarmLocatorProduct>,
}

/// Builds a valid real [`TransportLocatorTranslationProduct`] via [`TransportLocatorTranslationProduct::try_new`].
pub fn build_transport_locator_translation_product(
    overrides: TransportLocatorTranslationProductOverrides,
) -> TransportLocatorTranslationProduct {
    TransportLocatorTranslationProduct::try_new(
        build_transport_locator_translation_constructor_params(
            TransportLocatorTranslationConstructorParamsOverrides {
                form: overrides.form,
                target: overrides.target,
                locator: overrides.locator,
            },
        ),
    )
    .expect("built TransportLocatorTranslationConstructorParams satisfy translation invariants")
}

/// Optional field overrides for [`build_validate_transport_locator_translation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateTransportLocatorTranslationParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportLocatorTranslationForm>,
}

/// Builds [`ValidateTransportLocatorTranslationParams`] with documented defaults.
pub fn build_validate_transport_locator_translation_params(
    overrides: ValidateTransportLocatorTranslationParamsOverrides,
) -> ValidateTransportLocatorTranslationParams {
    ValidateTransportLocatorTranslationParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_transport_locator_translation_form(Default::default())),
    }
}

/// Optional field overrides for [`build_transport_locator_translation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportLocatorTranslationViewOverrides {
    /// Optional replacement [`TransportLocatorTranslationForm`].
    pub form: Option<TransportLocatorTranslationForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement [`SwarmLocatorView`].
    pub locator: Option<SwarmLocatorView>,
}

/// Builds a valid [`TransportLocatorTranslationView`].
pub fn build_transport_locator_translation_view(
    overrides: TransportLocatorTranslationViewOverrides,
) -> TransportLocatorTranslationView {
    let default_prod = build_transport_locator_translation_product(Default::default());
    let default_target_view = default_prod
        .target()
        .validate_receipt(ValidateSwarmObjectTargetParams {
            accepted_form: default_prod.form().target_form,
        })
        .expect("default translation target validates cleanly");
    let default_locator_view = default_prod
        .locator()
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: default_prod.form().swarm_locator_form(),
        })
        .expect("default translation locator decodes cleanly")
        .view;
    TransportLocatorTranslationView {
        form: overrides.form.unwrap_or_else(|| default_prod.form()),
        target: overrides.target.unwrap_or(default_target_view),
        locator: overrides.locator.unwrap_or(default_locator_view),
    }
}
