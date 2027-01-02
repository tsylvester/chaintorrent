//! Reusable `test-support` `Overrides` and `build_*` builders for `BS33` canonical header, slot,
//! and strict-ascending sorted byte-set value objects and parameter structs.

#![allow(clippy::expect_used)]

use super::interface::{ByteLengthBounds, FieldFrame, FieldFrameSchema};
use super::interface_bs33_header::{
    BS33_MAGIC_BYTES, Bs33EncodingVersion, Bs33FrameHeader, Bs33FrameHeaderConstructorParams,
    CanonicalSortedByteSet, CanonicalSortedByteSetConstructorParams, ClosedEnumTagU8,
    DecodeBs33HeadedFrameParams, DecodeBs33HeadedFramePayload, DecodeBs33HeadedFrameSuccessReturn,
    DecodeBs33HeaderParams, DecodeBs33HeaderPayload, DecodeBs33HeaderSuccessReturn,
    DecodeCanonicalSortedByteSetParams, EncodeBs33HeadedFrameParams, EncodeBs33HeadedFramePayload,
};
use super::mock::{
    ByteLengthBoundsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, build_byte_length_bounds, build_field_frame,
    build_field_frame_schema,
};

const DEFAULT_BS33_MAGIC: [u8; BS33_MAGIC_BYTES] = *b"CT01";

/// Override fields for [`build_bs33_frame_header_constructor_params`] and [`build_bs33_frame_header`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bs33FrameHeaderConstructorParamsOverrides {
    /// Optional replacement `4`-byte magic prefix.
    pub magic: Option<[u8; BS33_MAGIC_BYTES]>,
    /// Optional replacement [`Bs33EncodingVersion`].
    pub version: Option<Bs33EncodingVersion>,
    /// Optional replacement `u16be` field count.
    pub field_count: Option<u16>,
}

/// Builds valid [`Bs33FrameHeaderConstructorParams`] (`magic = *b"CT01"`, `V1`, `field_count = 3`).
#[must_use]
pub fn build_bs33_frame_header_constructor_params(
    overrides: Bs33FrameHeaderConstructorParamsOverrides,
) -> Bs33FrameHeaderConstructorParams {
    Bs33FrameHeaderConstructorParams {
        magic: overrides.magic.unwrap_or(DEFAULT_BS33_MAGIC),
        version: overrides.version.unwrap_or(Bs33EncodingVersion::V1),
        field_count: overrides.field_count.unwrap_or(3),
    }
}

/// Builds a validated [`Bs33FrameHeader`] via [`Bs33FrameHeader::try_new`].
#[must_use]
pub fn build_bs33_frame_header(
    overrides: Bs33FrameHeaderConstructorParamsOverrides,
) -> Bs33FrameHeader {
    Bs33FrameHeader::try_new(build_bs33_frame_header_constructor_params(overrides))
        .expect("built Bs33FrameHeaderConstructorParams satisfy Bs33FrameHeader invariants")
}

/// Override fields for [`build_decode_bs33_header_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeaderParamsOverrides {
    /// Optional replacement `expected_magic`.
    pub expected_magic: Option<[u8; BS33_MAGIC_BYTES]>,
    /// Optional replacement `expected_field_count`.
    pub expected_field_count: Option<u16>,
    /// Optional replacement `max_frame_bytes`.
    pub max_frame_bytes: Option<usize>,
}

/// Builds valid [`DecodeBs33HeaderParams`] matching [`build_bs33_frame_header`] defaults.
#[must_use]
pub fn build_decode_bs33_header_params(
    overrides: DecodeBs33HeaderParamsOverrides,
) -> DecodeBs33HeaderParams {
    DecodeBs33HeaderParams {
        expected_magic: overrides.expected_magic.unwrap_or(DEFAULT_BS33_MAGIC),
        expected_field_count: overrides.expected_field_count.unwrap_or(3),
        max_frame_bytes: overrides.max_frame_bytes.unwrap_or(1024),
    }
}

/// Override fields for [`build_decode_bs33_header_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeaderPayloadOverrides;

/// Builds [`DecodeBs33HeaderPayload`], taking borrowed `bytes` ahead of `overrides`.
#[must_use]
pub fn build_decode_bs33_header_payload<'a>(
    bytes: &'a [u8],
    _overrides: DecodeBs33HeaderPayloadOverrides,
) -> DecodeBs33HeaderPayload<'a> {
    DecodeBs33HeaderPayload { bytes }
}

/// Override fields for [`build_decode_bs33_header_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeaderSuccessReturnOverrides {
    /// Optional replacement [`Bs33FrameHeader`].
    pub header: Option<Bs33FrameHeader>,
}

/// Builds [`DecodeBs33HeaderSuccessReturn`], taking borrowed `remaining` ahead of `overrides`.
#[must_use]
pub fn build_decode_bs33_header_success_return<'a>(
    remaining: &'a [u8],
    overrides: DecodeBs33HeaderSuccessReturnOverrides,
) -> DecodeBs33HeaderSuccessReturn<'a> {
    DecodeBs33HeaderSuccessReturn {
        header: overrides
            .header
            .unwrap_or_else(|| build_bs33_frame_header(Default::default())),
        remaining,
    }
}

/// Override fields for [`build_encode_bs33_headed_frame_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeBs33HeadedFrameParamsOverrides {
    /// Optional replacement `4`-byte magic prefix.
    pub magic: Option<[u8; BS33_MAGIC_BYTES]>,
    /// Optional replacement [`Bs33EncodingVersion`].
    pub version: Option<Bs33EncodingVersion>,
    /// Optional replacement [`FieldFrameSchema`].
    pub schema: Option<FieldFrameSchema>,
}

/// Builds valid [`EncodeBs33HeadedFrameParams`].
#[must_use]
pub fn build_encode_bs33_headed_frame_params(
    overrides: EncodeBs33HeadedFrameParamsOverrides,
) -> EncodeBs33HeadedFrameParams {
    EncodeBs33HeadedFrameParams {
        magic: overrides.magic.unwrap_or(DEFAULT_BS33_MAGIC),
        version: overrides.version.unwrap_or(Bs33EncodingVersion::V1),
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for [`build_encode_bs33_headed_frame_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeBs33HeadedFramePayloadOverrides;

/// Builds [`EncodeBs33HeadedFramePayload`], taking borrowed `frame` ahead of `overrides`.
#[must_use]
pub fn build_encode_bs33_headed_frame_payload<'a>(
    frame: &'a FieldFrame,
    _overrides: EncodeBs33HeadedFramePayloadOverrides,
) -> EncodeBs33HeadedFramePayload<'a> {
    EncodeBs33HeadedFramePayload { frame }
}

/// Override fields for [`build_decode_bs33_headed_frame_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeadedFrameParamsOverrides {
    /// Optional replacement `expected_magic`.
    pub expected_magic: Option<[u8; BS33_MAGIC_BYTES]>,
    /// Optional replacement [`FieldFrameSchema`].
    pub schema: Option<FieldFrameSchema>,
}

/// Builds valid [`DecodeBs33HeadedFrameParams`].
#[must_use]
pub fn build_decode_bs33_headed_frame_params(
    overrides: DecodeBs33HeadedFrameParamsOverrides,
) -> DecodeBs33HeadedFrameParams {
    DecodeBs33HeadedFrameParams {
        expected_magic: overrides.expected_magic.unwrap_or(DEFAULT_BS33_MAGIC),
        schema: overrides.schema.unwrap_or_else(|| {
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
        }),
    }
}

/// Override fields for [`build_decode_bs33_headed_frame_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeadedFramePayloadOverrides;

/// Builds [`DecodeBs33HeadedFramePayload`], taking borrowed `bytes` ahead of `overrides`.
#[must_use]
pub fn build_decode_bs33_headed_frame_payload<'a>(
    bytes: &'a [u8],
    _overrides: DecodeBs33HeadedFramePayloadOverrides,
) -> DecodeBs33HeadedFramePayload<'a> {
    DecodeBs33HeadedFramePayload { bytes }
}

/// Override fields for [`build_decode_bs33_headed_frame_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeBs33HeadedFrameSuccessReturnOverrides {
    /// Optional replacement [`Bs33FrameHeader`].
    pub header: Option<Bs33FrameHeader>,
    /// Optional replacement [`FieldFrame`].
    pub frame: Option<FieldFrame>,
}

/// Builds valid [`DecodeBs33HeadedFrameSuccessReturn`].
#[must_use]
pub fn build_decode_bs33_headed_frame_success_return(
    overrides: DecodeBs33HeadedFrameSuccessReturnOverrides,
) -> DecodeBs33HeadedFrameSuccessReturn {
    DecodeBs33HeadedFrameSuccessReturn {
        header: overrides
            .header
            .unwrap_or_else(|| build_bs33_frame_header(Default::default())),
        frame: overrides
            .frame
            .unwrap_or_else(|| build_field_frame(FieldFrameConstructorParamsOverrides::default())),
    }
}

/// Override fields for [`build_closed_enum_tag_u8`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClosedEnumTagU8Overrides {
    /// Optional replacement `u8` tag (`1_u8` by default).
    pub tag: Option<u8>,
}

/// Builds a validated [`ClosedEnumTagU8`] via [`ClosedEnumTagU8::admit`].
#[must_use]
pub fn build_closed_enum_tag_u8(overrides: ClosedEnumTagU8Overrides) -> ClosedEnumTagU8 {
    let raw_tag = overrides.tag.unwrap_or(1_u8);
    ClosedEnumTagU8::admit(0, raw_tag, &[raw_tag])
        .expect("single-element allowed_tags containing raw_tag always admits ClosedEnumTagU8")
}

/// Override fields for [`build_canonical_sorted_byte_set_constructor_params`] and [`build_canonical_sorted_byte_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanonicalSortedByteSetConstructorParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<usize>,
    /// Optional replacement `min_items`.
    pub min_items: Option<usize>,
    /// Optional replacement `max_items`.
    pub max_items: Option<usize>,
    /// Optional replacement `item_bounds`.
    pub item_bounds: Option<ByteLengthBounds>,
    /// Optional replacement `items`.
    pub items: Option<Vec<Vec<u8>>>,
}

/// Builds valid [`CanonicalSortedByteSetConstructorParams`] with two strictly ascending 2-byte items.
#[must_use]
pub fn build_canonical_sorted_byte_set_constructor_params(
    overrides: CanonicalSortedByteSetConstructorParamsOverrides,
) -> CanonicalSortedByteSetConstructorParams {
    CanonicalSortedByteSetConstructorParams {
        slot_index: overrides.slot_index.unwrap_or(0),
        min_items: overrides.min_items.unwrap_or(0),
        max_items: overrides.max_items.unwrap_or(16),
        item_bounds: overrides.item_bounds.unwrap_or_else(|| {
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(1),
                max_bytes: Some(32),
            })
        }),
        items: overrides
            .items
            .unwrap_or_else(|| vec![vec![0x01, 0x02], vec![0x01, 0x03]]),
    }
}

/// Builds a validated [`CanonicalSortedByteSet`] via [`CanonicalSortedByteSet::try_new`].
#[must_use]
pub fn build_canonical_sorted_byte_set(
    overrides: CanonicalSortedByteSetConstructorParamsOverrides,
) -> CanonicalSortedByteSet {
    CanonicalSortedByteSet::try_new(build_canonical_sorted_byte_set_constructor_params(
        overrides,
    ))
    .expect("built CanonicalSortedByteSetConstructorParams satisfy strict ascending set invariants")
}

/// Override fields for [`build_decode_canonical_sorted_byte_set_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeCanonicalSortedByteSetParamsOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<usize>,
    /// Optional replacement `min_items`.
    pub min_items: Option<usize>,
    /// Optional replacement `max_items`.
    pub max_items: Option<usize>,
    /// Optional replacement `item_bounds`.
    pub item_bounds: Option<ByteLengthBounds>,
}

/// Builds valid [`DecodeCanonicalSortedByteSetParams`] matching [`build_canonical_sorted_byte_set`] defaults.
#[must_use]
pub fn build_decode_canonical_sorted_byte_set_params(
    overrides: DecodeCanonicalSortedByteSetParamsOverrides,
) -> DecodeCanonicalSortedByteSetParams {
    DecodeCanonicalSortedByteSetParams {
        slot_index: overrides.slot_index.unwrap_or(0),
        min_items: overrides.min_items.unwrap_or(0),
        max_items: overrides.max_items.unwrap_or(16),
        item_bounds: overrides.item_bounds.unwrap_or_else(|| {
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(1),
                max_bytes: Some(32),
            })
        }),
    }
}
