//! Test-support owned-object `*Overrides` and `build_*` builders for `piece_geometry`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use super::interface::{
    AES_CTR_BLOCK_BYTES, AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams, EncodeGroupIndexParams,
    EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
    GroupIndexForm, GroupIndexProduct, GroupIndexView, GroupSpan, MIN_PIECE_SIZE_BYTES,
    PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceIndex,
    PieceIndexConstructorParams, PieceSize, PieceSizeConstructorParams, PieceSpan,
    ResolveGroupSpanParams, ResolvePieceSpanParams,
};
use super::mock_proptest::MalformedPieceGeometryStrategyParams;
use super::mock_proptest_group::MalformedGroupIndexStrategyParams;

const DEFAULT_GROUP_SIZE_BYTES: u32 = MIN_PIECE_SIZE_BYTES * 4;
const DEFAULT_TOTAL_EXTENT_BYTES: u128 = 131_072;

/// Override fields for `build_piece_size_constructor_params` and `build_piece_size`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceSizeConstructorParamsOverrides {
    /// Optional replacement for `bytes`.
    pub bytes: Option<u32>,
}

/// Builds valid `PieceSizeConstructorParams` (`16 KiB` by default).
pub fn build_piece_size_constructor_params(
    overrides: PieceSizeConstructorParamsOverrides,
) -> PieceSizeConstructorParams {
    PieceSizeConstructorParams {
        bytes: overrides.bytes.unwrap_or(MIN_PIECE_SIZE_BYTES),
    }
}

/// Builds a real validated `PieceSize` via `PieceSize::try_new`.
pub fn build_piece_size(overrides: PieceSizeConstructorParamsOverrides) -> PieceSize {
    PieceSize::try_new(build_piece_size_constructor_params(overrides))
        .expect("built PieceSizeConstructorParams satisfy PieceSize invariants")
}

/// Override fields for `build_piece_group_size_constructor_params` and `build_piece_group_size`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceGroupSizeConstructorParamsOverrides {
    /// Optional replacement for `bytes`.
    pub bytes: Option<u32>,
}

/// Builds valid `PieceGroupSizeConstructorParams` (`64 KiB` = `4 * 16 KiB` by default).
pub fn build_piece_group_size_constructor_params(
    overrides: PieceGroupSizeConstructorParamsOverrides,
) -> PieceGroupSizeConstructorParams {
    PieceGroupSizeConstructorParams {
        bytes: overrides.bytes.unwrap_or(DEFAULT_GROUP_SIZE_BYTES),
    }
}

/// Builds a real validated `PieceGroupSize` via `PieceGroupSize::try_new`.
pub fn build_piece_group_size(
    overrides: PieceGroupSizeConstructorParamsOverrides,
) -> PieceGroupSize {
    PieceGroupSize::try_new(build_piece_group_size_constructor_params(overrides))
        .expect("built PieceGroupSizeConstructorParams satisfy PieceGroupSize invariants")
}

/// Override fields for `build_addressable_extent_constructor_params` and `build_addressable_extent`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressableExtentConstructorParamsOverrides {
    /// Optional replacement for `counter_layout`.
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement for `total_bytes`.
    pub total_bytes: Option<u128>,
}

/// Builds valid `AddressableExtentConstructorParams` (`SixtyFourIvSixtyFour`, `128 KiB` by default).
pub fn build_addressable_extent_constructor_params(
    overrides: AddressableExtentConstructorParamsOverrides,
) -> AddressableExtentConstructorParams {
    AddressableExtentConstructorParams {
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        total_bytes: overrides.total_bytes.unwrap_or(DEFAULT_TOTAL_EXTENT_BYTES),
    }
}

/// Builds a real validated `AddressableExtent` via `AddressableExtent::try_new`.
pub fn build_addressable_extent(
    overrides: AddressableExtentConstructorParamsOverrides,
) -> AddressableExtent {
    AddressableExtent::try_new(build_addressable_extent_constructor_params(overrides))
        .expect("built AddressableExtentConstructorParams satisfy AddressableExtent invariants")
}

/// Override fields for `build_piece_index_constructor_params` and `build_piece_index`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceIndexConstructorParamsOverrides {
    /// Optional replacement for `index`.
    pub index: Option<u64>,
}

/// Builds valid `PieceIndexConstructorParams` (`0` by default).
pub fn build_piece_index_constructor_params(
    overrides: PieceIndexConstructorParamsOverrides,
) -> PieceIndexConstructorParams {
    PieceIndexConstructorParams {
        index: overrides.index.unwrap_or(0),
    }
}

/// Builds a real validated `PieceIndex` via `PieceIndex::try_new`.
pub fn build_piece_index(overrides: PieceIndexConstructorParamsOverrides) -> PieceIndex {
    PieceIndex::try_new(build_piece_index_constructor_params(overrides))
        .expect("built PieceIndexConstructorParams satisfy PieceIndex invariants")
}

/// Override fields for `build_group_index_constructor_params` and `build_group_index`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupIndexConstructorParamsOverrides {
    /// Optional replacement for `index`.
    pub index: Option<u64>,
}

/// Builds valid `GroupIndexConstructorParams` (`0` by default).
pub fn build_group_index_constructor_params(
    overrides: GroupIndexConstructorParamsOverrides,
) -> GroupIndexConstructorParams {
    GroupIndexConstructorParams {
        index: overrides.index.unwrap_or(0),
    }
}

/// Builds a real validated `GroupIndex` via `GroupIndex::try_new`.
pub fn build_group_index(overrides: GroupIndexConstructorParamsOverrides) -> GroupIndex {
    GroupIndex::try_new(build_group_index_constructor_params(overrides))
        .expect("built GroupIndexConstructorParams satisfy GroupIndex invariants")
}

/// Override fields for `build_piece_geometry_constructor_params` and `build_piece_geometry`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceGeometryConstructorParamsOverrides {
    /// Optional replacement for `piece_size`.
    pub piece_size: Option<PieceSize>,
    /// Optional replacement for `piece_group_size`.
    pub piece_group_size: Option<PieceGroupSize>,
    /// Optional replacement for `addressable_extent`.
    pub addressable_extent: Option<AddressableExtent>,
}

/// Builds valid `PieceGeometryConstructorParams` aligning `piece_group_size` to `piece_size`.
pub fn build_piece_geometry_constructor_params(
    overrides: PieceGeometryConstructorParamsOverrides,
) -> PieceGeometryConstructorParams {
    let piece_size = overrides
        .piece_size
        .unwrap_or_else(|| build_piece_size(PieceSizeConstructorParamsOverrides::default()));
    let piece_group_size = overrides.piece_group_size.unwrap_or_else(|| {
        let default_bytes = if DEFAULT_GROUP_SIZE_BYTES >= piece_size.bytes()
            && DEFAULT_GROUP_SIZE_BYTES.is_multiple_of(piece_size.bytes())
        {
            DEFAULT_GROUP_SIZE_BYTES
        } else {
            piece_size.bytes()
        };
        build_piece_group_size(PieceGroupSizeConstructorParamsOverrides {
            bytes: Some(default_bytes),
        })
    });
    let addressable_extent = overrides.addressable_extent.unwrap_or_else(|| {
        build_addressable_extent(AddressableExtentConstructorParamsOverrides::default())
    });
    PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    }
}

/// Builds a real validated `PieceGeometry` via `PieceGeometry::try_new`.
pub fn build_piece_geometry(overrides: PieceGeometryConstructorParamsOverrides) -> PieceGeometry {
    PieceGeometry::try_new(build_piece_geometry_constructor_params(overrides))
        .expect("built PieceGeometryConstructorParams satisfy PieceGeometry invariants")
}

/// Override fields for `build_resolve_piece_span_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolvePieceSpanParamsOverrides {
    /// Optional replacement for `piece_index`.
    pub piece_index: Option<PieceIndex>,
}

/// Builds `ResolvePieceSpanParams` (`piece_index: 0` by default).
pub fn build_resolve_piece_span_params(
    overrides: ResolvePieceSpanParamsOverrides,
) -> ResolvePieceSpanParams {
    ResolvePieceSpanParams {
        piece_index: overrides
            .piece_index
            .unwrap_or_else(|| build_piece_index(PieceIndexConstructorParamsOverrides::default())),
    }
}

/// Override fields for `build_piece_span`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceSpanOverrides {
    /// Optional replacement for `piece_index`.
    pub piece_index: Option<PieceIndex>,
    /// Optional replacement for `containing_group_index`.
    pub containing_group_index: Option<GroupIndex>,
    /// Optional replacement for `piece_offset_in_group`.
    pub piece_offset_in_group: Option<u32>,
    /// Optional replacement for `byte_offset`.
    pub byte_offset: Option<u128>,
    /// Optional replacement for `byte_length`.
    pub byte_length: Option<u32>,
    /// Optional replacement for `starting_block_index`.
    pub starting_block_index: Option<u64>,
    /// Optional replacement for `block_count`.
    pub block_count: Option<u32>,
    /// Optional replacement for `ending_block_index`.
    pub ending_block_index: Option<u64>,
}

/// Builds a valid `PieceSpan` (piece `0` of a `16 KiB`-piece geometry by default).
pub fn build_piece_span(overrides: PieceSpanOverrides) -> PieceSpan {
    let default_blocks = MIN_PIECE_SIZE_BYTES / AES_CTR_BLOCK_BYTES;
    let starting_block_index = overrides.starting_block_index.unwrap_or(0);
    let block_count = overrides.block_count.unwrap_or(default_blocks);
    PieceSpan {
        piece_index: overrides
            .piece_index
            .unwrap_or_else(|| build_piece_index(PieceIndexConstructorParamsOverrides::default())),
        containing_group_index: overrides
            .containing_group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        piece_offset_in_group: overrides.piece_offset_in_group.unwrap_or(0),
        byte_offset: overrides.byte_offset.unwrap_or(0),
        byte_length: overrides.byte_length.unwrap_or(MIN_PIECE_SIZE_BYTES),
        starting_block_index,
        block_count,
        ending_block_index: overrides
            .ending_block_index
            .unwrap_or_else(|| starting_block_index + u64::from(block_count.saturating_sub(1))),
    }
}

/// Override fields for `build_resolve_group_span_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveGroupSpanParamsOverrides {
    /// Optional replacement for `group_index`.
    pub group_index: Option<GroupIndex>,
}

/// Builds `ResolveGroupSpanParams` (`group_index: 0` by default).
pub fn build_resolve_group_span_params(
    overrides: ResolveGroupSpanParamsOverrides,
) -> ResolveGroupSpanParams {
    ResolveGroupSpanParams {
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
    }
}

/// Override fields for `build_group_span`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupSpanOverrides {
    /// Optional replacement for `group_index`.
    pub group_index: Option<GroupIndex>,
    /// Optional replacement for `first_piece_index`.
    pub first_piece_index: Option<PieceIndex>,
    /// Optional replacement for `piece_count_in_group`.
    pub piece_count_in_group: Option<u32>,
    /// Optional replacement for `byte_offset`.
    pub byte_offset: Option<u128>,
    /// Optional replacement for `byte_length`.
    pub byte_length: Option<u32>,
    /// Optional replacement for `starting_block_index`.
    pub starting_block_index: Option<u64>,
    /// Optional replacement for `block_count`.
    pub block_count: Option<u32>,
    /// Optional replacement for `ending_block_index`.
    pub ending_block_index: Option<u64>,
}

/// Builds a valid `GroupSpan` (group `0` of a `64 KiB`-group / `16 KiB`-piece geometry by default).
pub fn build_group_span(overrides: GroupSpanOverrides) -> GroupSpan {
    let default_blocks = DEFAULT_GROUP_SIZE_BYTES / AES_CTR_BLOCK_BYTES;
    let starting_block_index = overrides.starting_block_index.unwrap_or(0);
    let block_count = overrides.block_count.unwrap_or(default_blocks);
    GroupSpan {
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        first_piece_index: overrides
            .first_piece_index
            .unwrap_or_else(|| build_piece_index(PieceIndexConstructorParamsOverrides::default())),
        piece_count_in_group: overrides.piece_count_in_group.unwrap_or(4),
        byte_offset: overrides.byte_offset.unwrap_or(0),
        byte_length: overrides.byte_length.unwrap_or(DEFAULT_GROUP_SIZE_BYTES),
        starting_block_index,
        block_count,
        ending_block_index: overrides
            .ending_block_index
            .unwrap_or_else(|| starting_block_index + u64::from(block_count.saturating_sub(1))),
    }
}

/// Override fields for `build_group_index_view`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupIndexViewOverrides {
    /// Optional replacement for `group_index`.
    pub group_index: Option<GroupIndex>,
}

/// Builds a valid `GroupIndexView`.
pub fn build_group_index_view(overrides: GroupIndexViewOverrides) -> GroupIndexView {
    GroupIndexView {
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
    }
}

/// Override fields for `build_encode_group_index_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeGroupIndexParamsOverrides {
    /// Optional replacement for `form`.
    pub form: Option<GroupIndexForm>,
    /// Optional replacement for `view`.
    pub view: Option<GroupIndexView>,
}

/// Builds valid `EncodeGroupIndexParams` (`GroupIndexForm::FieldFrame` by default).
pub fn build_encode_group_index_params(
    overrides: EncodeGroupIndexParamsOverrides,
) -> EncodeGroupIndexParams {
    EncodeGroupIndexParams {
        form: overrides.form.unwrap_or(GroupIndexForm::FieldFrame),
        view: overrides
            .view
            .unwrap_or_else(|| build_group_index_view(GroupIndexViewOverrides::default())),
    }
}

/// Override fields for `build_decode_group_index_receipt_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeGroupIndexReceiptParamsOverrides {
    /// Optional replacement for `accepted_form`.
    pub accepted_form: Option<GroupIndexForm>,
}

/// Builds `DecodeGroupIndexReceiptParams` (`GroupIndexForm::FieldFrame` by default).
pub fn build_decode_group_index_receipt_params(
    overrides: DecodeGroupIndexReceiptParamsOverrides,
) -> DecodeGroupIndexReceiptParams {
    DecodeGroupIndexReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(GroupIndexForm::FieldFrame),
    }
}

/// Override fields for `build_group_index_product`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupIndexProductOverrides {
    /// Optional replacement for `form`.
    pub form: Option<GroupIndexForm>,
    /// Optional replacement for `view`.
    pub view: Option<GroupIndexView>,
}

/// Builds a real `GroupIndexProduct` via `GroupIndexProduct::encode`.
pub fn build_group_index_product(overrides: GroupIndexProductOverrides) -> GroupIndexProduct {
    GroupIndexProduct::encode(build_encode_group_index_params(
        EncodeGroupIndexParamsOverrides {
            form: overrides.form,
            view: overrides.view,
        },
    ))
    .expect("built EncodeGroupIndexParams encode into a valid GroupIndexProduct")
}

/// Override fields for `build_piece_geometry_view`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceGeometryViewOverrides {
    /// Optional replacement for `geometry`.
    pub geometry: Option<PieceGeometry>,
}

/// Builds a valid `PieceGeometryView`.
pub fn build_piece_geometry_view(overrides: PieceGeometryViewOverrides) -> PieceGeometryView {
    PieceGeometryView {
        geometry: overrides.geometry.unwrap_or_else(|| {
            build_piece_geometry(PieceGeometryConstructorParamsOverrides::default())
        }),
    }
}

const DEFAULT_PIECE_GEOMETRY_FORM: PieceGeometryForm = PieceGeometryForm::FieldFrame {
    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    extent_width: ExtentWireWidth::SixtyFour,
};

/// Override fields for `build_encode_piece_geometry_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodePieceGeometryParamsOverrides {
    /// Optional replacement for `form`.
    pub form: Option<PieceGeometryForm>,
    /// Optional replacement for `view`.
    pub view: Option<PieceGeometryView>,
}

/// Builds valid `EncodePieceGeometryParams` aligning default `form` and `view` counter layouts.
pub fn build_encode_piece_geometry_params(
    overrides: EncodePieceGeometryParamsOverrides,
) -> EncodePieceGeometryParams {
    match (overrides.form, overrides.view) {
        (Some(form), Some(view)) => EncodePieceGeometryParams { form, view },
        (Some(form), None) => {
            let extent = build_addressable_extent(AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(form.counter_layout()),
                total_bytes: None,
            });
            let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
                addressable_extent: Some(extent),
                ..PieceGeometryConstructorParamsOverrides::default()
            });
            EncodePieceGeometryParams {
                form,
                view: PieceGeometryView { geometry },
            }
        }
        (None, Some(view)) => {
            let extent_width = if view
                .geometry
                .addressable_extent()
                .total_bytes_u64()
                .is_some()
            {
                ExtentWireWidth::SixtyFour
            } else {
                ExtentWireWidth::TwoFiftySix
            };
            EncodePieceGeometryParams {
                form: PieceGeometryForm::FieldFrame {
                    counter_layout: view.geometry.counter_layout(),
                    extent_width,
                },
                view,
            }
        }
        (None, None) => EncodePieceGeometryParams {
            form: DEFAULT_PIECE_GEOMETRY_FORM,
            view: build_piece_geometry_view(PieceGeometryViewOverrides::default()),
        },
    }
}

/// Override fields for `build_decode_piece_geometry_receipt_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodePieceGeometryReceiptParamsOverrides {
    /// Optional replacement for `accepted_form`.
    pub accepted_form: Option<PieceGeometryForm>,
}

/// Builds `DecodePieceGeometryReceiptParams` (`FieldFrame` + `SixtyFourIvSixtyFour` + `SixtyFour` by default).
pub fn build_decode_piece_geometry_receipt_params(
    overrides: DecodePieceGeometryReceiptParamsOverrides,
) -> DecodePieceGeometryReceiptParams {
    DecodePieceGeometryReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DEFAULT_PIECE_GEOMETRY_FORM),
    }
}

/// Override fields for `build_piece_geometry_product`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PieceGeometryProductOverrides {
    /// Optional replacement for `form`.
    pub form: Option<PieceGeometryForm>,
    /// Optional replacement for `view`.
    pub view: Option<PieceGeometryView>,
}

/// Builds a real `PieceGeometryProduct` via `PieceGeometryProduct::encode`.
pub fn build_piece_geometry_product(
    overrides: PieceGeometryProductOverrides,
) -> PieceGeometryProduct {
    PieceGeometryProduct::encode(build_encode_piece_geometry_params(
        EncodePieceGeometryParamsOverrides {
            form: overrides.form,
            view: overrides.view,
        },
    ))
    .expect("built EncodePieceGeometryParams encode into a valid PieceGeometryProduct")
}

/// Override fields for `build_malformed_group_index_strategy_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MalformedGroupIndexStrategyParamsOverrides {
    /// Optional replacement for `form`.
    pub form: Option<GroupIndexForm>,
}

/// Builds `MalformedGroupIndexStrategyParams` (`GroupIndexForm::FieldFrame` by default).
pub fn build_malformed_group_index_strategy_params(
    overrides: MalformedGroupIndexStrategyParamsOverrides,
) -> MalformedGroupIndexStrategyParams {
    MalformedGroupIndexStrategyParams {
        form: overrides.form.unwrap_or(GroupIndexForm::FieldFrame),
    }
}

/// Override fields for `build_malformed_piece_geometry_strategy_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MalformedPieceGeometryStrategyParamsOverrides {
    /// Optional replacement for `form`.
    pub form: Option<PieceGeometryForm>,
}

/// Builds `MalformedPieceGeometryStrategyParams` (`DEFAULT_PIECE_GEOMETRY_FORM` by default).
pub fn build_malformed_piece_geometry_strategy_params(
    overrides: MalformedPieceGeometryStrategyParamsOverrides,
) -> MalformedPieceGeometryStrategyParams {
    MalformedPieceGeometryStrategyParams {
        form: overrides.form.unwrap_or(DEFAULT_PIECE_GEOMETRY_FORM),
    }
}
