//! Unit tests for ascending lowest-index `EvmAbiCodec::decode_frame` dynamic-length, dynamic-bounds,
//! dynamic-tail-truncation, and dynamic-tail-padding refusals.

#![allow(clippy::expect_used, clippy::panic)]

use ct_canonical_frame::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, FieldDescriptor, FieldFrameSchemaConstructorParamsOverrides,
    FieldKind, ICanonicalWordCodec, build_byte_length_bounds, build_decode_frame_params,
    build_decode_frame_payload, build_field_frame_schema,
};

use super::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-LENGTH, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL@v2, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-PADDING
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending index on truncated dynamic length words, U256 dynamic length words exceeding u32::MAX, out-of-bounds ByteLengthBounds lengths ahead of tail reads, truncated or unpadded 32-byte dynamic tail words, and non-zero trailing dynamic-tail right-padding bytes.
/// Arrange: 8-case table pairing direct per-row built schemas with truncated dynamic length slices, an unrepresentable U256 length slice, over-max and under-min length slices, unpadded and multi-word truncated tail slices, and a dirty tail-padding slice.
/// Act: invoke decode_frame once per case.
/// Assert: every case returns Err with its exact expected TruncatedField, NonCanonicalEncoding, or FieldLengthOutOfBounds variant at the lowest offending index.
#[test]
fn decode_frame_halts_at_lowest_index_dynamic_length_bounds_tail_truncation_and_tail_padding_refusals()
 {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);

    let mut partial_len_wire = [0_u8; 112];
    partial_len_wire[31] = 1;
    partial_len_wire[63] = 96;

    let mut before_tail_wire = [0_u8; 48];
    before_tail_wire[31] = 64;

    let mut non_canonical_len_wire = [0_u8; 128];
    non_canonical_len_wire[31] = 1;
    non_canonical_len_wire[63] = 96;
    non_canonical_len_wire[96 + 27] = 0x01;

    let mut over_bounds_wire = [0_u8; 128];
    over_bounds_wire[31] = 1;
    over_bounds_wire[63] = 96;
    over_bounds_wire[127] = 99;

    let mut under_bounds_wire = [0_u8; 192];
    under_bounds_wire[31] = 1;
    under_bounds_wire[63] = 96;
    under_bounds_wire[95] = 160;
    under_bounds_wire[127] = 1;
    under_bounds_wire[128] = 0xAA;
    under_bounds_wire[191] = 9;

    let mut unpadded_tail_wire = [0_u8; 131];
    unpadded_tail_wire[31] = 1;
    unpadded_tail_wire[63] = 96;
    unpadded_tail_wire[127] = 3;
    unpadded_tail_wire[128..131].copy_from_slice(&[0xDE, 0xAD, 0xBE]);

    let mut multi_word_trunc_wire = [0_u8; 176];
    multi_word_trunc_wire[31] = 1;
    multi_word_trunc_wire[63] = 96;
    multi_word_trunc_wire[127] = 33;
    multi_word_trunc_wire[128..161].copy_from_slice(&[0xAB_u8; 33]);

    let mut dirty_tail_pad_wire = [0_u8; 224];
    dirty_tail_pad_wire[31] = 1;
    dirty_tail_pad_wire[63] = 96;
    dirty_tail_pad_wire[95] = 160;
    dirty_tail_pad_wire[127] = 3;
    dirty_tail_pad_wire[128..131].copy_from_slice(&[0x11, 0x22, 0x33]);
    dirty_tail_pad_wire[159] = 0x80;
    dirty_tail_pad_wire[191] = 2;
    dirty_tail_pad_wire[192..194].copy_from_slice(&[0x44, 0x55]);
    dirty_tail_pad_wire[194] = 0xFF;

    let cases = [
        (
            "partial_dynamic_length_word_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(4),
                                    ..Default::default()
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(4),
                                    ..Default::default()
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&partial_len_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 32,
                remaining_bytes: 16,
            },
        ),
        (
            "missing_dynamic_length_word_at_index_0",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(4),
                                    ..Default::default()
                                },
                            )),
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&before_tail_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 0,
            },
        ),
        (
            "u256_dynamic_length_exceeds_u32_max_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-LENGTH",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(8),
                                    ..Default::default()
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(8),
                                    ..Default::default()
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&non_canonical_len_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "dynamic_length_above_max_bytes_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(4),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(4),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&over_bounds_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 99,
            },
        ),
        (
            "dynamic_length_below_min_bytes_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(4),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(4),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&under_bounds_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
            },
        ),
        (
            "unpadded_single_word_dynamic_tail_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL@v2",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(40),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(8),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&unpadded_tail_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 32,
                remaining_bytes: 3,
            },
        ),
        (
            "truncated_multi_word_dynamic_tail_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL@v2",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(40),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(8),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&multi_word_trunc_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 48,
            },
        ),
        (
            "dirty_dynamic_tail_right_padding_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(36),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(1),
                                    max_bytes: Some(8),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&dirty_tail_pad_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected_err)| {
            (
                case_name,
                branch_tag,
                codec.decode_frame(params, payload),
                expected_err,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected_err) in outcomes {
        assert_eq!(
            outcome,
            Err(expected_err),
            "case {case_name} ({branch_tag}) failed",
        );
    }
} // decode_frame_halts_at_lowest_index_dynamic_length_bounds_tail_truncation_and_tail_padding_refusals
