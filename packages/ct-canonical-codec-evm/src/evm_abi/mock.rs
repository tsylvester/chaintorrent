//! Test-support owned-object `Overrides`, `build_*` builders, and shrinking malformed EVM ABI wire-byte `proptest`
//! strategy `arb_malformed_evm_abi_bytes`.

#![allow(clippy::expect_used)]

use ct_canonical_frame::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParamsOverrides,
    FieldValue, ICanonicalWordCodec, MAX_FIELD_FRAME_BYTES, build_field_frame_schema,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParams};

/// Override fields for `build_evm_abi_codec_constructor_params` and `build_evm_abi_codec`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvmAbiCodecConstructorParamsOverrides;

/// Builds `EvmAbiCodecConstructorParams`.
pub fn build_evm_abi_codec_constructor_params(
    _overrides: EvmAbiCodecConstructorParamsOverrides,
) -> EvmAbiCodecConstructorParams {
    EvmAbiCodecConstructorParams
}

/// Builds a real `EvmAbiCodec` instance via `EvmAbiCodec::new`.
pub fn build_evm_abi_codec(overrides: EvmAbiCodecConstructorParamsOverrides) -> EvmAbiCodec {
    EvmAbiCodec::new(build_evm_abi_codec_constructor_params(overrides))
}

/// Parameters for `arb_malformed_evm_abi_bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedEvmAbiStrategyParams {
    /// Validated schema under which generated wire vectors must fail `EvmAbiCodec::decode_frame`.
    pub schema: FieldFrameSchema,
    /// Valid canonical `EvmAbiCodec` wire encoding for `schema` used as the corruption seed.
    pub canonical_bytes: Vec<u8>,
}

/// Override fields for `build_malformed_evm_abi_strategy_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedEvmAbiStrategyParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
    /// Optional replacement for `canonical_bytes`.
    pub canonical_bytes: Option<Vec<u8>>,
}

/// Builds `MalformedEvmAbiStrategyParams` with matching default schema and canonical `EvmAbiCodec` bytes.
pub fn build_malformed_evm_abi_strategy_params(
    overrides: MalformedEvmAbiStrategyParamsOverrides,
) -> MalformedEvmAbiStrategyParams {
    let schema = overrides.schema.unwrap_or_else(|| {
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
    });
    let canonical_bytes = overrides.canonical_bytes.unwrap_or_else(|| {
        let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
        let frame = sample_evm_abi_frame_for_schema(&schema);
        codec
            .encode_frame(
                EncodeFrameParams {
                    schema: schema.clone(),
                },
                EncodeFramePayload { frame: &frame },
            )
            .expect("sample EVM ABI frame encodes canonically under schema")
            .bytes
    });
    MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes,
    }
}

const fn evm_descriptor_head_bytes(descriptor: FieldDescriptor) -> usize {
    match descriptor {
        FieldDescriptor::Bytes64 => 64,
        FieldDescriptor::Bool
        | FieldDescriptor::Uint8
        | FieldDescriptor::Uint16
        | FieldDescriptor::Uint32
        | FieldDescriptor::Uint64
        | FieldDescriptor::Uint256
        | FieldDescriptor::Bytes20
        | FieldDescriptor::Bytes32
        | FieldDescriptor::Bytes(_) => EVM_ABI_WORD_BYTES,
    }
}

fn schema_static_head_bytes(schema: &FieldFrameSchema) -> usize {
    schema.descriptors().iter().fold(0_usize, |acc, desc| {
        acc.saturating_add(evm_descriptor_head_bytes(*desc))
    })
}

fn sample_evm_abi_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let static_head_bytes = schema_static_head_bytes(schema);
    let dynamic_count = schema
        .descriptors()
        .iter()
        .filter(|desc| matches!(desc, FieldDescriptor::Bytes(_)))
        .count();
    let min_overhead =
        static_head_bytes.saturating_add(dynamic_count.saturating_mul(EVM_ABI_WORD_BYTES));
    let per_dynamic_padded_budget = schema
        .max_encoded_bytes()
        .saturating_sub(min_overhead)
        .checked_div(dynamic_count)
        .map_or(0, |per_slot| {
            per_slot
                .checked_div(EVM_ABI_WORD_BYTES)
                .unwrap_or(0)
                .saturating_mul(EVM_ABI_WORD_BYTES)
        });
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
            FieldDescriptor::Bytes20 => FieldValue::Bytes20([0xEE_u8; 20]),
            FieldDescriptor::Bytes32 => FieldValue::Bytes32([0xDD_u8; 32]),
            FieldDescriptor::Bytes64 => FieldValue::Bytes64([0xCC_u8; 64]),
            FieldDescriptor::Bytes(bounds) => {
                let max_fitting = bounds
                    .max_bytes
                    .min(per_dynamic_padded_budget)
                    .min(MAX_FIELD_FRAME_BYTES)
                    .max(bounds.min_bytes);
                let target_len = if !max_fitting.is_multiple_of(EVM_ABI_WORD_BYTES) {
                    max_fitting
                } else if max_fitting > bounds.min_bytes {
                    max_fitting.saturating_sub(1)
                } else {
                    max_fitting
                };
                FieldValue::Bytes(vec![0xAB_u8; target_len])
            }
        })
        .collect();
    FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("sample EVM ABI frame satisfies FieldFrame invariants")
}

#[derive(Clone, Copy)]
struct ByteRange {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct DynamicSlotLayout {
    head_offset: usize,
    tail_offset: usize,
    bounds: ByteLengthBounds,
    actual_bytes: Option<usize>,
    padding_range: Option<ByteRange>,
}

struct ParsedEvmAbiLayout {
    static_head_bytes: usize,
    bool_word_offsets: Vec<usize>,
    static_zero_pad_ranges: Vec<ByteRange>,
    dynamic_slots: Vec<DynamicSlotLayout>,
}

fn locate_canonical_evm_abi_layout(
    schema: &FieldFrameSchema,
    canonical: &[u8],
) -> ParsedEvmAbiLayout {
    let static_head_bytes = schema_static_head_bytes(schema);
    let mut bool_word_offsets = Vec::new();
    let mut static_zero_pad_ranges = Vec::new();
    let mut dynamic_slots = Vec::new();
    let mut head_cursor: usize = 0;
    let mut tail_cursor: usize = static_head_bytes;

    for descriptor in schema.descriptors() {
        let head_width = evm_descriptor_head_bytes(*descriptor);
        let head_end = head_cursor.saturating_add(head_width);
        if head_end <= canonical.len() {
            match *descriptor {
                FieldDescriptor::Bool => {
                    bool_word_offsets.push(head_cursor);
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(31),
                    });
                }
                FieldDescriptor::Uint8 => {
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(31),
                    });
                }
                FieldDescriptor::Uint16 => {
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(30),
                    });
                }
                FieldDescriptor::Uint32 => {
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(28),
                    });
                }
                FieldDescriptor::Uint64 => {
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(24),
                    });
                }
                FieldDescriptor::Bytes20 => {
                    static_zero_pad_ranges.push(ByteRange {
                        start: head_cursor.saturating_add(20),
                        end: head_cursor.saturating_add(32),
                    });
                }
                FieldDescriptor::Uint256 | FieldDescriptor::Bytes32 | FieldDescriptor::Bytes64 => {}
                FieldDescriptor::Bytes(bounds) => {
                    let mut actual_bytes = None;
                    let mut padding_range = None;
                    let slot_tail_offset = tail_cursor;
                    let len_end = slot_tail_offset.saturating_add(EVM_ABI_WORD_BYTES);
                    if let Some(len_word) = canonical.get(slot_tail_offset..len_end)
                        && len_word.starts_with(&[0_u8; 28])
                        && let Some(low_four) = len_word.get(28..32)
                    {
                        let len_arr: [u8; 4] = low_four
                            .try_into()
                            .expect("4-byte dynamic length slice converts to [u8; 4]");
                        let parsed = usize::try_from(u32::from_be_bytes(len_arr))
                            .expect("u32 length fits in usize");
                        let padded = parsed
                            .div_ceil(EVM_ABI_WORD_BYTES)
                            .saturating_mul(EVM_ABI_WORD_BYTES);
                        let data_start = len_end;
                        let pad_start = data_start.saturating_add(parsed);
                        let pad_end = data_start.saturating_add(padded);
                        if pad_end <= canonical.len() {
                            actual_bytes = Some(parsed);
                            if pad_start < pad_end {
                                padding_range = Some(ByteRange {
                                    start: pad_start,
                                    end: pad_end,
                                });
                            }
                            tail_cursor = pad_end;
                        }
                    }
                    dynamic_slots.push(DynamicSlotLayout {
                        head_offset: head_cursor,
                        tail_offset: slot_tail_offset,
                        bounds,
                        actual_bytes,
                        padding_range,
                    });
                }
            }
        }
        head_cursor = head_end;
    }

    ParsedEvmAbiLayout {
        static_head_bytes,
        bool_word_offsets,
        static_zero_pad_ranges,
        dynamic_slots,
    }
}

fn write_usize_word_be(target_word: &mut [u8], value: usize) {
    target_word.fill(0);
    let value_u64 = u64::try_from(value).expect("usize offset fits in u64");
    if let Some(low_eight) = target_word.get_mut(24..32) {
        low_eight.copy_from_slice(&value_u64.to_be_bytes());
    }
}

fn pick_evm_abi_offset(range: ByteRange, rel: usize) -> usize {
    let span = range.end.saturating_sub(range.start).max(1);
    let delta = rel.checked_rem(span).unwrap_or(0);
    range.start.saturating_add(delta)
}

fn write_evm_abi_u32_len_word_be(out: &mut [u8], tail_offset: usize, len_u32: u32) {
    let upper_end = tail_offset.saturating_add(28);
    let word_end = tail_offset.saturating_add(EVM_ABI_WORD_BYTES);
    out[tail_offset..upper_end].fill(0);
    out[upper_end..word_end].copy_from_slice(&len_u32.to_be_bytes());
}

/// Composes shrinking `proptest` byte-corruption strategies refused by `EvmAbiCodec::decode_frame`.
pub fn arb_malformed_evm_abi_bytes(
    params: MalformedEvmAbiStrategyParams,
) -> BoxedStrategy<Vec<u8>> {
    let max_limit = params.schema.max_encoded_bytes();
    let layout = locate_canonical_evm_abi_layout(&params.schema, &params.canonical_bytes);
    let static_head_bytes = layout.static_head_bytes;
    let base = params.canonical_bytes;

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = Vec::new();

    // 1. Over-limit wire vectors.
    arms.push(
        (1_usize..=EVM_ABI_WORD_BYTES, any::<u8>())
            .prop_map(move |(extra, fill)| vec![fill; max_limit.saturating_add(extra)])
            .boxed(),
    );

    // 2. Empty-header-truncated (0-byte) wire vector.
    arms.push(Just(Vec::new()).boxed());

    // 3. Static-head-truncated wire vectors (1..static_head_bytes).
    let head_trunc_base = base.clone();
    arms.push(
        (1_usize..static_head_bytes)
            .prop_map(move |cut| {
                if cut <= head_trunc_base.len() {
                    head_trunc_base[..cut].to_vec()
                } else {
                    vec![0_u8; cut]
                }
            })
            .boxed(),
    );

    // 4. Word-misaligned wire vectors (length not a multiple of 32).
    let misaligned_base = base.clone();
    arms.push(
        collection::vec(any::<u8>(), 1..EVM_ABI_WORD_BYTES)
            .prop_map(move |fragment| {
                let mut out = if misaligned_base.len().is_multiple_of(EVM_ABI_WORD_BYTES) {
                    misaligned_base.clone()
                } else {
                    vec![0_u8; static_head_bytes]
                };
                out.extend_from_slice(&fragment);
                out
            })
            .boxed(),
    );

    // 5. Trailing-byte wire vectors (both non-32B fragments and extra 32B words).
    let trailing_base = base.clone();
    arms.push(
        prop_oneof![
            collection::vec(any::<u8>(), 1..EVM_ABI_WORD_BYTES),
            any::<u8>().prop_map(|fill| vec![fill; EVM_ABI_WORD_BYTES]),
        ]
        .prop_map(move |extra| {
            let mut out = trailing_base.clone();
            out.extend_from_slice(&extra);
            out
        })
        .boxed(),
    );

    // 6a. Non-canonical Bool domain value (0x02..=0xFF in word[31]).
    if !layout.bool_word_offsets.is_empty() {
        let bool_offsets = layout.bool_word_offsets;
        let bool_base = base.clone();
        arms.push(
            (0_usize..bool_offsets.len(), 2_u8..=u8::MAX)
                .prop_map(move |(slot, bad_bool)| {
                    let mut out = bool_base.clone();
                    let pos = bool_offsets[slot].saturating_add(31);
                    out[pos] = bad_bool;
                    out
                })
                .boxed(),
        );
    }

    // 6b. Non-canonical static-word padding (Bool, Uint8..=Uint64, right-padded Bytes20).
    if !layout.static_zero_pad_ranges.is_empty() {
        let pad_ranges = layout.static_zero_pad_ranges;
        let static_pad_base = base.clone();
        arms.push(
            (0_usize..pad_ranges.len(), 0_usize..32_usize, 1_u8..=u8::MAX)
                .prop_map(move |(slot, rel, non_zero)| {
                    let mut out = static_pad_base.clone();
                    let pos = pick_evm_abi_offset(pad_ranges[slot], rel);
                    out[pos] = non_zero;
                    out
                })
                .boxed(),
        );
    }

    // 7. Non-canonical dynamic head offset (overflowing U256, static-head, misaligned, forward-gap).
    if !layout.dynamic_slots.is_empty() {
        let offset_slots = layout.dynamic_slots.clone();
        let offset_base = base.clone();
        arms.push(
            (0_usize..offset_slots.len(), 0_u8..4_u8, 1_u8..=u8::MAX)
                .prop_map(move |(slot_idx, mode, non_zero)| {
                    let mut out = offset_base.clone();
                    let slot = offset_slots[slot_idx];
                    let head_end = slot.head_offset.saturating_add(EVM_ABI_WORD_BYTES);
                    let head_word = &mut out[slot.head_offset..head_end];
                    match mode {
                        0 => head_word[0] = non_zero,
                        1 => head_word.fill(0),
                        2 => write_usize_word_be(head_word, slot.tail_offset.saturating_add(1)),
                        _ => write_usize_word_be(
                            head_word,
                            slot.tail_offset.saturating_add(EVM_ABI_WORD_BYTES),
                        ),
                    }
                    out
                })
                .boxed(),
        );
    }

    // 8. Non-canonical (upper 28 bytes non-zero) or out-of-bounds dynamic Bytes length word.
    let tail_len_slots: Vec<DynamicSlotLayout> = layout
        .dynamic_slots
        .iter()
        .copied()
        .filter(|slot| slot.tail_offset.saturating_add(EVM_ABI_WORD_BYTES) <= base.len())
        .collect();
    if !tail_len_slots.is_empty() {
        let upper_len_slots = tail_len_slots.clone();
        let upper_len_base = base.clone();
        arms.push(
            (
                0_usize..upper_len_slots.len(),
                0_usize..28_usize,
                1_u8..=u8::MAX,
            )
                .prop_map(move |(slot_idx, upper_pos, non_zero)| {
                    let mut out = upper_len_base.clone();
                    let pos = upper_len_slots[slot_idx]
                        .tail_offset
                        .saturating_add(upper_pos);
                    out[pos] = non_zero;
                    out
                })
                .boxed(),
        );

        let oob_len_slots = tail_len_slots;
        let oob_len_base = base.clone();
        arms.push(
            (0_usize..oob_len_slots.len(), any::<bool>())
                .prop_map(move |(slot_idx, prefer_under_min)| {
                    let mut out = oob_len_base.clone();
                    let slot = oob_len_slots[slot_idx];
                    let invalid_len = if prefer_under_min && slot.bounds.min_bytes > 0 {
                        0_u32
                    } else {
                        u32::try_from(slot.bounds.max_bytes.saturating_add(1)).unwrap_or(u32::MAX)
                    };
                    write_evm_abi_u32_len_word_be(&mut out, slot.tail_offset, invalid_len);
                    out
                })
                .boxed(),
        );
    }

    // 9. Dynamic-tail-truncated wire vectors (static_head_bytes..base.len()).
    if base.len() > static_head_bytes {
        let tail_trunc_base = base.clone();
        arms.push(
            (static_head_bytes..tail_trunc_base.len())
                .prop_map(move |cut| tail_trunc_base[..cut].to_vec())
                .boxed(),
        );
    }

    // 10. Non-canonical dynamic-tail right-padding wire vectors.
    let pad_slots: Vec<DynamicSlotLayout> = layout
        .dynamic_slots
        .into_iter()
        .filter(|slot| {
            slot.padding_range.is_some()
                || matches!(
                    slot.actual_bytes,
                    Some(actual)
                        if actual > 0
                            && actual.is_multiple_of(EVM_ABI_WORD_BYTES)
                            && actual > slot.bounds.min_bytes
                            && slot
                                .tail_offset
                                .saturating_add(EVM_ABI_WORD_BYTES)
                                .saturating_add(actual)
                                <= base.len()
                )
        })
        .collect();
    if !pad_slots.is_empty() {
        let dyn_pad_base = base;
        arms.push(
            (0_usize..pad_slots.len(), 0_usize..32_usize, 1_u8..=u8::MAX)
                .prop_map(move |(slot_idx, rel, non_zero)| {
                    let mut out = dyn_pad_base.clone();
                    let slot = pad_slots[slot_idx];
                    if let Some(range) = slot.padding_range {
                        let pos = pick_evm_abi_offset(range, rel);
                        out[pos] = non_zero;
                    } else if let Some(actual) = slot.actual_bytes {
                        let shrunk_actual = actual.saturating_sub(1);
                        let shrunk_len = u32::try_from(shrunk_actual)
                            .expect("shrunk dynamic length fits in u32");
                        write_evm_abi_u32_len_word_be(&mut out, slot.tail_offset, shrunk_len);
                        let dirty_pos = slot
                            .tail_offset
                            .saturating_add(EVM_ABI_WORD_BYTES)
                            .saturating_add(shrunk_actual);
                        out[dirty_pos] = non_zero;
                    }
                    out
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}
