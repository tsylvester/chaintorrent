//! Shrinking malformed `512`-bit (`QRVM_WORD_BYTES = 64`) word-frame byte `proptest` strategy
//! `arb_malformed_512_word_frame_bytes` and its typed parameter builder.

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldValue, ICanonicalWordCodec,
    MAX_FIELD_FRAME_BYTES,
};
use super::interface_bs33::QRVM_WORD_BYTES;
use super::mock::{FieldFrameSchemaConstructorParamsOverrides, build_field_frame_schema};
use super::mock_bs33::{
    Canonical512WordCodecConstructorParamsOverrides, build_canonical_512_word_codec,
};

/// Parameters for `arb_malformed_512_word_frame_bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedWord512FrameStrategyParams {
    /// Validated schema under which generated wire vectors must fail `Canonical512WordCodec::decode_frame`.
    pub schema: FieldFrameSchema,
    /// Valid canonical `Canonical512WordCodec` wire encoding for `schema` used as the corruption seed.
    pub canonical_bytes: Vec<u8>,
}

/// Override fields for `build_malformed_word512_frame_strategy_params`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedWord512FrameStrategyParamsOverrides {
    /// Optional replacement for `schema`.
    pub schema: Option<FieldFrameSchema>,
    /// Optional replacement for `canonical_bytes`.
    pub canonical_bytes: Option<Vec<u8>>,
}

/// Builds `MalformedWord512FrameStrategyParams` with matching default schema and canonical `Canonical512WordCodec` bytes.
pub fn build_malformed_word512_frame_strategy_params(
    overrides: MalformedWord512FrameStrategyParamsOverrides,
) -> MalformedWord512FrameStrategyParams {
    let schema = overrides.schema.unwrap_or_else(|| {
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default())
    });
    let canonical_bytes = overrides.canonical_bytes.unwrap_or_else(|| {
        let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
        let frame = sample_word512_frame_for_schema(&schema);
        codec
            .encode_frame(
                EncodeFrameParams {
                    schema: schema.clone(),
                },
                EncodeFramePayload { frame: &frame },
            )
            .expect("sample 512-bit word frame encodes canonically under schema")
            .bytes
    });
    MalformedWord512FrameStrategyParams {
        schema,
        canonical_bytes,
    }
}

fn sample_word512_frame_for_schema(schema: &FieldFrameSchema) -> FieldFrame {
    let static_head_bytes = schema.field_count().saturating_mul(QRVM_WORD_BYTES);
    let dynamic_count = schema
        .descriptors()
        .iter()
        .filter(|desc| matches!(desc, FieldDescriptor::Bytes(_)))
        .count();
    let min_overhead =
        static_head_bytes.saturating_add(dynamic_count.saturating_mul(QRVM_WORD_BYTES));
    let per_dynamic_padded_budget = schema
        .max_encoded_bytes()
        .saturating_sub(min_overhead)
        .checked_div(dynamic_count)
        .map_or(0, |per_slot| {
            per_slot
                .checked_div(QRVM_WORD_BYTES)
                .unwrap_or(0)
                .saturating_mul(QRVM_WORD_BYTES)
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
                let target_len = if !max_fitting.is_multiple_of(QRVM_WORD_BYTES) {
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
        .expect("sample 512-bit word frame satisfies FieldFrame invariants")
}

#[derive(Clone, Copy)]
struct Word512ByteRange {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct Word512DynamicSlotLayout {
    head_offset: usize,
    tail_offset: usize,
    bounds: ByteLengthBounds,
    actual_bytes: Option<usize>,
    padding_range: Option<Word512ByteRange>,
}

struct ParsedWord512Layout {
    static_head_bytes: usize,
    bool_word_offsets: Vec<usize>,
    static_zero_pad_ranges: Vec<Word512ByteRange>,
    dynamic_slots: Vec<Word512DynamicSlotLayout>,
}

fn locate_canonical_word512_layout(
    schema: &FieldFrameSchema,
    canonical: &[u8],
) -> ParsedWord512Layout {
    let static_head_bytes = schema.field_count().saturating_mul(QRVM_WORD_BYTES);
    let mut bool_word_offsets = Vec::new();
    let mut static_zero_pad_ranges = Vec::new();
    let mut dynamic_slots = Vec::new();
    let mut head_cursor: usize = 0;
    let mut tail_cursor: usize = static_head_bytes;

    for descriptor in schema.descriptors() {
        let head_end = head_cursor.saturating_add(QRVM_WORD_BYTES);
        if head_end <= canonical.len() {
            match *descriptor {
                FieldDescriptor::Bool => {
                    bool_word_offsets.push(head_cursor);
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(63),
                    });
                }
                FieldDescriptor::Uint8 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(63),
                    });
                }
                FieldDescriptor::Uint16 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(62),
                    });
                }
                FieldDescriptor::Uint32 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(60),
                    });
                }
                FieldDescriptor::Uint64 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(56),
                    });
                }
                FieldDescriptor::Uint256 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor,
                        end: head_cursor.saturating_add(32),
                    });
                }
                FieldDescriptor::Bytes20 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor.saturating_add(20),
                        end: head_end,
                    });
                }
                FieldDescriptor::Bytes32 => {
                    static_zero_pad_ranges.push(Word512ByteRange {
                        start: head_cursor.saturating_add(32),
                        end: head_end,
                    });
                }
                FieldDescriptor::Bytes64 => {}
                FieldDescriptor::Bytes(bounds) => {
                    let mut actual_bytes = None;
                    let mut padding_range = None;
                    let slot_tail_offset = tail_cursor;
                    let len_end = slot_tail_offset.saturating_add(QRVM_WORD_BYTES);
                    if let Some(len_word) = canonical.get(slot_tail_offset..len_end)
                        && len_word.starts_with(&[0_u8; 56])
                        && let Some(low_eight) = len_word.get(56..64)
                    {
                        let len_arr: [u8; 8] = low_eight
                            .try_into()
                            .expect("8-byte dynamic length slice converts to [u8; 8]");
                        if let Ok(parsed) = usize::try_from(u64::from_be_bytes(len_arr)) {
                            let padded = parsed
                                .div_ceil(QRVM_WORD_BYTES)
                                .saturating_mul(QRVM_WORD_BYTES);
                            let pad_start = len_end.saturating_add(parsed);
                            let pad_end = len_end.saturating_add(padded);
                            if pad_end <= canonical.len() {
                                actual_bytes = Some(parsed);
                                if pad_start < pad_end {
                                    padding_range = Some(Word512ByteRange {
                                        start: pad_start,
                                        end: pad_end,
                                    });
                                }
                                tail_cursor = pad_end;
                            }
                        }
                    }
                    dynamic_slots.push(Word512DynamicSlotLayout {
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

    ParsedWord512Layout {
        static_head_bytes,
        bool_word_offsets,
        static_zero_pad_ranges,
        dynamic_slots,
    }
}

fn pick_word512_offset(range: Word512ByteRange, rel: usize) -> usize {
    let span = range.end.saturating_sub(range.start).max(1);
    let delta = rel.checked_rem(span).unwrap_or(0);
    range.start.saturating_add(delta)
}

fn write_word512_u64_be(out: &mut [u8], word_offset: usize, value: u64) {
    let high_end = word_offset.saturating_add(56);
    let word_end = word_offset.saturating_add(QRVM_WORD_BYTES);
    out[word_offset..high_end].fill(0);
    out[high_end..word_end].copy_from_slice(&value.to_be_bytes());
}

/// Composes shrinking `proptest` byte-corruption strategies refused by `Canonical512WordCodec::decode_frame`.
pub fn arb_malformed_512_word_frame_bytes(
    params: MalformedWord512FrameStrategyParams,
) -> BoxedStrategy<Vec<u8>> {
    let max_limit = params.schema.max_encoded_bytes();
    let layout = locate_canonical_word512_layout(&params.schema, &params.canonical_bytes);
    let static_head_bytes = layout.static_head_bytes;
    let base = params.canonical_bytes;

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = Vec::new();

    // 1. Over-limit wire vectors.
    arms.push(
        (1_usize..=QRVM_WORD_BYTES, any::<u8>())
            .prop_map(move |(extra, fill)| vec![fill; max_limit.saturating_add(extra)])
            .boxed(),
    );

    // 2. Header-truncated (< 64-byte) wire vectors.
    arms.push(collection::vec(any::<u8>(), 0..QRVM_WORD_BYTES).boxed());

    // 3. Mid-word and tail-truncated wire vectors (64..base.len()).
    if base.len() > QRVM_WORD_BYTES {
        let trunc_base = base.clone();
        arms.push(
            (QRVM_WORD_BYTES..trunc_base.len())
                .prop_map(move |cut| trunc_base[..cut].to_vec())
                .boxed(),
        );
    } else if static_head_bytes > QRVM_WORD_BYTES {
        arms.push(
            (QRVM_WORD_BYTES..static_head_bytes)
                .prop_map(|cut| vec![0_u8; cut])
                .boxed(),
        );
    }

    // 4. Trailing-byte wire vectors (both non-64B fragments and extra 64B words).
    let trailing_base = base.clone();
    arms.push(
        prop_oneof![
            collection::vec(any::<u8>(), 1..QRVM_WORD_BYTES),
            any::<u8>().prop_map(|fill| vec![fill; QRVM_WORD_BYTES]),
        ]
        .prop_map(move |extra| {
            let mut out = trailing_base.clone();
            out.extend_from_slice(&extra);
            out
        })
        .boxed(),
    );

    // 5. Non-canonical Bool byte (0x02..=0xFF in word[63]).
    if !layout.bool_word_offsets.is_empty() {
        let bool_offsets = layout.bool_word_offsets;
        let bool_base = base.clone();
        arms.push(
            (0_usize..bool_offsets.len(), 2_u8..=u8::MAX)
                .prop_map(move |(slot, bad_bool)| {
                    let mut out = bool_base.clone();
                    let pos = bool_offsets[slot].saturating_add(63);
                    out[pos] = bad_bool;
                    out
                })
                .boxed(),
        );
    }

    // 6. Non-zero leading/trailing 64-byte static slot padding.
    if !layout.static_zero_pad_ranges.is_empty() {
        let pad_ranges = layout.static_zero_pad_ranges;
        let pad_base = base.clone();
        arms.push(
            (0_usize..pad_ranges.len(), 0_usize..64_usize, 1_u8..=u8::MAX)
                .prop_map(move |(slot, rel, non_zero)| {
                    let mut out = pad_base.clone();
                    let pos = pick_word512_offset(pad_ranges[slot], rel);
                    out[pos] = non_zero;
                    out
                })
                .boxed(),
        );
    }

    // 7. Non-canonical dynamic-tail head offset (dirty high bytes 0..56, into-head, misaligned, forward-gap).
    if !layout.dynamic_slots.is_empty() {
        let offset_slots = layout.dynamic_slots.clone();
        let offset_base = base.clone();
        arms.push(
            (0_usize..offset_slots.len(), 0_u8..4_u8, 1_u8..=u8::MAX)
                .prop_map(move |(slot_idx, mode, non_zero)| {
                    let mut out = offset_base.clone();
                    let slot = offset_slots[slot_idx];
                    match mode {
                        0 => out[slot.head_offset] = non_zero,
                        1 => write_word512_u64_be(&mut out, slot.head_offset, 0),
                        2 => {
                            let misaligned = u64::try_from(slot.tail_offset.saturating_add(1))
                                .expect("usize tail_offset fits in u64");
                            write_word512_u64_be(&mut out, slot.head_offset, misaligned);
                        }
                        _ => {
                            let forward_gap =
                                u64::try_from(slot.tail_offset.saturating_add(QRVM_WORD_BYTES))
                                    .expect("usize tail_offset fits in u64");
                            write_word512_u64_be(&mut out, slot.head_offset, forward_gap);
                        }
                    }
                    out
                })
                .boxed(),
        );
    }

    // 8. Non-canonical dynamic length word (dirty high bytes 0..56) and out-of-bounds Bytes length.
    let tail_len_slots: Vec<Word512DynamicSlotLayout> = layout
        .dynamic_slots
        .iter()
        .copied()
        .filter(|slot| slot.tail_offset.saturating_add(QRVM_WORD_BYTES) <= base.len())
        .collect();
    if !tail_len_slots.is_empty() {
        let high_len_slots = tail_len_slots.clone();
        let high_len_base = base.clone();
        arms.push(
            (
                0_usize..high_len_slots.len(),
                0_usize..56_usize,
                1_u8..=u8::MAX,
            )
                .prop_map(move |(slot_idx, high_pos, non_zero)| {
                    let mut out = high_len_base.clone();
                    let pos = high_len_slots[slot_idx]
                        .tail_offset
                        .saturating_add(high_pos);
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
                        0_u64
                    } else {
                        u64::try_from(slot.bounds.max_bytes.saturating_add(1)).unwrap_or(u64::MAX)
                    };
                    write_word512_u64_be(&mut out, slot.tail_offset, invalid_len);
                    out
                })
                .boxed(),
        );
    }

    // 9. Non-canonical dynamic-tail right-padding bytes in final 64-byte data word.
    let pad_slots: Vec<Word512DynamicSlotLayout> = layout
        .dynamic_slots
        .into_iter()
        .filter(|slot| {
            slot.padding_range.is_some()
                || matches!(
                    slot.actual_bytes,
                    Some(actual)
                        if actual > 0
                            && actual.is_multiple_of(QRVM_WORD_BYTES)
                            && actual > slot.bounds.min_bytes
                            && slot
                                .tail_offset
                                .saturating_add(QRVM_WORD_BYTES)
                                .saturating_add(actual)
                                <= base.len()
                )
        })
        .collect();
    if !pad_slots.is_empty() {
        let dyn_pad_base = base;
        arms.push(
            (0_usize..pad_slots.len(), 0_usize..64_usize, 1_u8..=u8::MAX)
                .prop_map(move |(slot_idx, rel, non_zero)| {
                    let mut out = dyn_pad_base.clone();
                    let slot = pad_slots[slot_idx];
                    if let Some(range) = slot.padding_range {
                        let pos = pick_word512_offset(range, rel);
                        out[pos] = non_zero;
                    } else if let Some(actual) = slot.actual_bytes {
                        let shrunk_actual = actual.saturating_sub(1);
                        let shrunk_u64 =
                            u64::try_from(shrunk_actual).expect("shrunk actual fits in u64");
                        write_word512_u64_be(&mut out, slot.tail_offset, shrunk_u64);
                        let dirty_pos = slot
                            .tail_offset
                            .saturating_add(QRVM_WORD_BYTES)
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
