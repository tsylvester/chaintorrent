//! Multi-sample boundary/interior `FieldFrame` `proptest` strategy and shrinking malformed wire-byte strategy.

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldValue, ICanonicalWordCodec,
    MAX_FIELD_FRAME_BYTES,
};
use super::mock::{
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, build_field_frame, build_field_frame_codec,
    build_field_frame_schema,
};
use super::mock_conformance::CodecConformanceRegressionCase;

/// Composes a `proptest` strategy emitting valid `FieldFrame` values covering boundary extremes and interior samples.
pub fn arb_field_frame_for_schema(schema: &FieldFrameSchema) -> BoxedStrategy<FieldFrame> {
    let field_strategies: Vec<BoxedStrategy<FieldValue>> = schema
        .descriptors()
        .iter()
        .copied()
        .map(arb_field_value_for_descriptor)
        .collect();
    field_strategies
        .prop_map(|fields| {
            FieldFrame::try_new(FieldFrameConstructorParams { fields })
                .expect("per-descriptor strategies emit fields within FieldFrame bounds")
        })
        .boxed()
}

fn arb_field_value_for_descriptor(descriptor: FieldDescriptor) -> BoxedStrategy<FieldValue> {
    match descriptor {
        FieldDescriptor::Bool => any::<bool>().prop_map(FieldValue::Bool).boxed(),
        FieldDescriptor::Uint8 => prop_oneof![Just(0_u8), Just(1_u8), Just(u8::MAX), any::<u8>()]
            .prop_map(FieldValue::Uint8)
            .boxed(),
        FieldDescriptor::Uint16 => {
            prop_oneof![Just(0_u16), Just(1_u16), Just(u16::MAX), any::<u16>()]
                .prop_map(FieldValue::Uint16)
                .boxed()
        }
        FieldDescriptor::Uint32 => {
            prop_oneof![Just(0_u32), Just(1_u32), Just(u32::MAX), any::<u32>()]
                .prop_map(FieldValue::Uint32)
                .boxed()
        }
        FieldDescriptor::Uint64 => {
            prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), any::<u64>()]
                .prop_map(FieldValue::Uint64)
                .boxed()
        }
        FieldDescriptor::Uint256 => {
            let mut one = [0_u8; 32];
            one[31] = 1;
            prop_oneof![
                Just([0_u8; 32]),
                Just(one),
                Just([0xFF_u8; 32]),
                any::<[u8; 32]>()
            ]
            .prop_map(FieldValue::Uint256)
            .boxed()
        }
        FieldDescriptor::Bytes20 => {
            prop_oneof![Just([0_u8; 20]), Just([0xFF_u8; 20]), any::<[u8; 20]>()]
                .prop_map(FieldValue::Bytes20)
                .boxed()
        }
        FieldDescriptor::Bytes32 => {
            prop_oneof![Just([0_u8; 32]), Just([0xFF_u8; 32]), any::<[u8; 32]>()]
                .prop_map(FieldValue::Bytes32)
                .boxed()
        }
        FieldDescriptor::Bytes64 => prop_oneof![
            Just([0_u8; 64]),
            Just([0xFF_u8; 64]),
            (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(|(left, right)| {
                let mut combined = [0_u8; 64];
                combined[..32].copy_from_slice(&left);
                combined[32..].copy_from_slice(&right);
                combined
            }),
        ]
        .prop_map(FieldValue::Bytes64)
        .boxed(),
        FieldDescriptor::Bytes(bounds) => {
            let (min_b, max_b) = (bounds.min_bytes, bounds.max_bytes);
            let min_arm = if min_b <= 256 {
                collection::vec(any::<u8>(), min_b).boxed()
            } else {
                any::<u8>().prop_map(move |fill| vec![fill; min_b]).boxed()
            };
            let max_arm = if max_b <= 256 {
                collection::vec(any::<u8>(), max_b).boxed()
            } else {
                any::<u8>().prop_map(move |fill| vec![fill; max_b]).boxed()
            };
            let interior_arm =
                collection::vec(any::<u8>(), min_b..=max_b.min(min_b.saturating_add(128))).boxed();
            prop_oneof![min_arm, max_arm, interior_arm]
                .prop_map(FieldValue::Bytes)
                .boxed()
        }
    }
}

/// Parameters for `arb_malformed_frame_bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedFrameStrategyParams {
    /// Validated schema under which generated wire vectors must fail `FieldFrameCodec::decode_frame`.
    pub schema: FieldFrameSchema,
    /// Valid canonical `FieldFrameCodec` wire encoding for `schema` used as the corruption seed.
    pub canonical_bytes: Vec<u8>,
}

/// Override fields for `build_malformed_frame_strategy_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedFrameStrategyParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
    /// Optional replacement for `canonical_bytes`.
    pub canonical_bytes: Option<Vec<u8>>,
}

/// Builds `MalformedFrameStrategyParams` with matching default schema and canonical `FieldFrameCodec` bytes.
pub fn build_malformed_frame_strategy_params(
    overrides: MalformedFrameStrategyParamsOverrides,
) -> MalformedFrameStrategyParams {
    let schema = overrides.schema.unwrap_or_else(|| {
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
    });
    let canonical_bytes = overrides.canonical_bytes.unwrap_or_else(|| {
        let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
        let frame = sample_boundary_frame_for_schema(&schema);
        codec
            .encode_frame(
                EncodeFrameParams {
                    schema: schema.clone(),
                },
                EncodeFramePayload { frame: &frame },
            )
            .expect("boundary sample frame encodes under schema")
            .bytes
    });
    MalformedFrameStrategyParams {
        schema,
        canonical_bytes,
    }
}

struct ParsedCanonicalLayout {
    tag_offsets: Vec<usize>,
    bool_value_offsets: Vec<usize>,
    bytes_len_offsets: Vec<(usize, ByteLengthBounds)>,
}

fn locate_canonical_layout(schema: &FieldFrameSchema, canonical: &[u8]) -> ParsedCanonicalLayout {
    let mut tag_offsets = Vec::new();
    let mut bool_value_offsets = Vec::new();
    let mut bytes_len_offsets = Vec::new();
    let mut cursor: usize = 2;
    for descriptor in schema.descriptors() {
        if cursor >= canonical.len() {
            break;
        }
        tag_offsets.push(cursor);
        let tag = canonical[cursor];
        cursor = cursor.saturating_add(1);
        match tag {
            0x01 => {
                if cursor < canonical.len() {
                    bool_value_offsets.push(cursor);
                }
                cursor = cursor.saturating_add(1);
            }
            0x02 => cursor = cursor.saturating_add(1),
            0x03 => cursor = cursor.saturating_add(2),
            0x04 => cursor = cursor.saturating_add(4),
            0x05 => cursor = cursor.saturating_add(8),
            0x06 | 0x08 => cursor = cursor.saturating_add(32),
            0x07 => cursor = cursor.saturating_add(20),
            0x09 => cursor = cursor.saturating_add(64),
            0x0A => {
                let len_end = cursor.saturating_add(4);
                if len_end <= canonical.len() {
                    if let FieldDescriptor::Bytes(bounds) = *descriptor {
                        bytes_len_offsets.push((cursor, bounds));
                    }
                    let len_bytes: [u8; 4] = canonical[cursor..len_end]
                        .try_into()
                        .expect("4-byte length slice converts to [u8; 4]");
                    let declared = usize::try_from(u32::from_be_bytes(len_bytes))
                        .expect("u32 length converts to usize");
                    cursor = len_end.saturating_add(declared);
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    ParsedCanonicalLayout {
        tag_offsets,
        bool_value_offsets,
        bytes_len_offsets,
    }
}

/// Composes shrinking `proptest` byte-corruption strategies refused by `FieldFrameCodec::decode_frame`.
pub fn arb_malformed_frame_bytes(params: MalformedFrameStrategyParams) -> BoxedStrategy<Vec<u8>> {
    let max_limit = params.schema.max_encoded_bytes();
    let expected_count = params.schema.field_count();
    let layout = locate_canonical_layout(&params.schema, &params.canonical_bytes);
    let base = params.canonical_bytes;

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = Vec::new();

    arms.push(
        (1_usize..=32_usize, any::<u8>())
            .prop_map(move |(extra, fill)| vec![fill; max_limit.saturating_add(extra)])
            .boxed(),
    );
    arms.push(prop_oneof![Just(Vec::new()), any::<u8>().prop_map(|b| vec![b])].boxed());

    if base.len() > 2 {
        let trunc_base = base.clone();
        arms.push(
            (2_usize..trunc_base.len())
                .prop_map(move |cut| trunc_base[..cut].to_vec())
                .boxed(),
        );
    }

    let trailing_base = base.clone();
    let max_trailing = max_limit.saturating_sub(trailing_base.len()).clamp(1, 32);
    arms.push(
        collection::vec(any::<u8>(), 1..=max_trailing)
            .prop_map(move |extra| {
                let mut out = trailing_base.clone();
                out.extend_from_slice(&extra);
                out
            })
            .boxed(),
    );

    let count_base = base.clone();
    arms.push(
        (0_u16..512_u16)
            .prop_map(move |raw| {
                let wrong = if usize::from(raw) >= expected_count {
                    raw.saturating_add(1)
                } else {
                    raw
                };
                let wrong_be = wrong.to_be_bytes();
                let mut out = if count_base.len() >= 2 {
                    count_base.clone()
                } else {
                    vec![0_u8; 2]
                };
                out[0] = wrong_be[0];
                out[1] = wrong_be[1];
                out
            })
            .boxed(),
    );

    if !layout.tag_offsets.is_empty() {
        let unknown_offsets = layout.tag_offsets.clone();
        let unknown_base = base.clone();
        let bad_tag_strategy = prop_oneof![Just(0x00_u8), 0x0B_u8..=0xFF_u8];
        arms.push(
            (0_usize..unknown_offsets.len(), bad_tag_strategy)
                .prop_map(move |(slot, bad_tag)| {
                    let mut out = unknown_base.clone();
                    out[unknown_offsets[slot]] = bad_tag;
                    out
                })
                .boxed(),
        );

        let kind_offsets = layout.tag_offsets;
        let kind_base = base.clone();
        arms.push(
            (0_usize..kind_offsets.len(), 1_u8..=9_u8)
                .prop_map(move |(slot, delta)| {
                    let mut out = kind_base.clone();
                    let pos = kind_offsets[slot];
                    let zero_based = out[pos].saturating_sub(1);
                    let shifted = zero_based
                        .saturating_add(delta)
                        .checked_rem(10)
                        .expect("non-zero closed wire-tag count 10")
                        .saturating_add(1);
                    out[pos] = shifted;
                    out
                })
                .boxed(),
        );
    }

    if !layout.bool_value_offsets.is_empty() {
        let bool_offsets = layout.bool_value_offsets;
        let bool_base = base.clone();
        arms.push(
            (0_usize..bool_offsets.len(), 0x02_u8..=0xFF_u8)
                .prop_map(move |(slot, non_canonical_byte)| {
                    let mut out = bool_base.clone();
                    out[bool_offsets[slot]] = non_canonical_byte;
                    out
                })
                .boxed(),
        );
    }

    if !layout.bytes_len_offsets.is_empty() {
        let len_offsets = layout.bytes_len_offsets;
        let len_base = base;
        arms.push(
            (0_usize..len_offsets.len())
                .prop_map(move |slot| {
                    let mut out = len_base.clone();
                    let (offset, bounds) = len_offsets[slot];
                    let invalid_len = if bounds.min_bytes > 0 {
                        0_u32
                    } else {
                        u32::try_from(bounds.max_bytes.saturating_add(1)).unwrap_or(u32::MAX)
                    };
                    let end = offset.saturating_add(4);
                    out[offset..end].copy_from_slice(&invalid_len.to_be_bytes());
                    out
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}

pub(super) fn sample_min_boundary_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let fields = schema
        .descriptors()
        .iter()
        .map(|descriptor| match *descriptor {
            FieldDescriptor::Bool => FieldValue::Bool(false),
            FieldDescriptor::Uint8 => FieldValue::Uint8(0),
            FieldDescriptor::Uint16 => FieldValue::Uint16(0),
            FieldDescriptor::Uint32 => FieldValue::Uint32(0),
            FieldDescriptor::Uint64 => FieldValue::Uint64(0),
            FieldDescriptor::Uint256 => FieldValue::Uint256([0_u8; 32]),
            FieldDescriptor::Bytes20 => FieldValue::Bytes20([0_u8; 20]),
            FieldDescriptor::Bytes32 => FieldValue::Bytes32([0_u8; 32]),
            FieldDescriptor::Bytes64 => FieldValue::Bytes64([0_u8; 64]),
            FieldDescriptor::Bytes(bounds) => FieldValue::Bytes(vec![0_u8; bounds.min_bytes]),
        })
        .collect();
    FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("min-boundary sample satisfies FieldFrame invariants")
}

pub(super) fn sample_boundary_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let cap_per_dynamic = schema
        .max_encoded_bytes()
        .checked_div(4)
        .unwrap_or(0)
        .min(MAX_FIELD_FRAME_BYTES);
    let fields = schema
        .descriptors()
        .iter()
        .map(|descriptor| match *descriptor {
            FieldDescriptor::Bool => FieldValue::Bool(true),
            FieldDescriptor::Uint8 => FieldValue::Uint8(u8::MAX),
            FieldDescriptor::Uint16 => FieldValue::Uint16(u16::MAX),
            FieldDescriptor::Uint32 => FieldValue::Uint32(u32::MAX),
            FieldDescriptor::Uint64 => FieldValue::Uint64(u64::MAX),
            FieldDescriptor::Uint256 => FieldValue::Uint256([0xFF_u8; 32]),
            FieldDescriptor::Bytes20 => FieldValue::Bytes20([0xFF_u8; 20]),
            FieldDescriptor::Bytes32 => FieldValue::Bytes32([0xFF_u8; 32]),
            FieldDescriptor::Bytes64 => FieldValue::Bytes64([0xFF_u8; 64]),
            FieldDescriptor::Bytes(bounds) => {
                let target_len = bounds.max_bytes.min(cap_per_dynamic).max(bounds.min_bytes);
                FieldValue::Bytes(vec![0xAB_u8; target_len])
            }
        })
        .collect();
    FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("max-boundary sample satisfies FieldFrame invariants")
}

fn all_ten_descriptors(max_dynamic_bytes: usize) -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Bool,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Uint32,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint256,
        FieldDescriptor::Bytes20,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 0,
            max_bytes: max_dynamic_bytes,
        }),
    ]
}

pub(super) fn default_conformance_schemas() -> Vec<FieldFrameSchema> {
    vec![
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(all_ten_descriptors(96)),
            max_encoded_bytes: Some(8192),
        }),
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 1,
                    max_bytes: 65,
                }),
                FieldDescriptor::Uint256,
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 0,
                    max_bytes: 33,
                }),
            ]),
            max_encoded_bytes: Some(4096),
        }),
    ]
}

pub(super) fn in_folder_persisted_regression_cases() -> Vec<CodecConformanceRegressionCase> {
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(all_ten_descriptors(65)),
        max_encoded_bytes: Some(8192),
    });
    let mut cases = vec![CodecConformanceRegressionCase {
        schema: schema.clone(),
        frame: sample_min_boundary_frame_for_schema(&schema),
    }];
    for (flag, fill, dyn_len) in [
        (false, 0x11_u8, 31_usize),
        (true, 0xFF_u8, 32_usize),
        (true, 0x5A_u8, 33_usize),
    ] {
        let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
            fields: Some(vec![
                FieldValue::Bool(flag),
                FieldValue::Uint8(fill),
                FieldValue::Uint16(u16::from_be_bytes([fill, 0x01])),
                FieldValue::Uint32(u32::from_be_bytes([fill, 0x00, 0x01, fill])),
                FieldValue::Uint64(u64::from_be_bytes([fill; 8])),
                FieldValue::Uint256([fill; 32]),
                FieldValue::Bytes20([fill; 20]),
                FieldValue::Bytes32([fill; 32]),
                FieldValue::Bytes64([fill; 64]),
                FieldValue::Bytes(vec![fill; dyn_len]),
            ]),
        });
        cases.push(CodecConformanceRegressionCase {
            schema: schema.clone(),
            frame,
        });
    }
    cases
}
