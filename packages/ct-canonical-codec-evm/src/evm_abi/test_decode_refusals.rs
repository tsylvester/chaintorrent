//! Unit tests for ascending lowest-index `EvmAbiCodec::decode_frame` static-head truncation, static-word
//! canonical padding/domain, and dynamic head-offset refusals.

#![allow(clippy::expect_used, clippy::panic)]

use ct_canonical_frame::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, FieldDescriptor, FieldFrameSchemaConstructorParamsOverrides,
    FieldKind, ICanonicalWordCodec, build_byte_length_bounds, build_decode_frame_params,
    build_decode_frame_payload, build_field_frame_schema,
};

use super::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD@v2, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending index on truncated or word-misaligned static head slots, non-canonical static word padding or Bool domain violations, and non-canonical U256 dynamic head offsets.
/// Arrange: 16-case table pairing direct per-row built schemas with 3 truncated static-head slices, 7 non-canonical static-word slices, and 6 non-canonical dynamic-offset slices (overflowing U256, into-head, misaligned, overlapping, out-of-order, forward-gap).
/// Act: invoke decode_frame once per case.
/// Assert: every case returns Err with its exact expected TruncatedField or NonCanonicalEncoding variant at the lowest offending index.
#[test]
fn decode_frame_halts_at_lowest_index_static_head_truncation_static_word_padding_and_dynamic_offset_refusals()
 {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let mut valid_head_96 = [0_u8; 96];
    valid_head_96[31] = 1;
    valid_head_96[32..96].copy_from_slice(&[0x33_u8; 64]);

    let mut base_static_96 = [0_u8; 96];
    base_static_96[..32].copy_from_slice(&[0xAA_u8; 32]);
    // Also corrupt index 2 so halting at lowest index 1 is non-incidental.
    base_static_96[95] = 0xFF;

    let mut w_bool_0x02 = base_static_96;
    w_bool_0x02[32 + 31] = 0x02;
    let mut w_bool_upper = base_static_96;
    w_bool_upper[32 + 30] = 0x01;
    let mut w_uint8_upper = base_static_96;
    w_uint8_upper[32 + 30] = 0x01;
    let mut w_uint16_upper = base_static_96;
    w_uint16_upper[32 + 29] = 0x01;
    let mut w_uint32_upper = base_static_96;
    w_uint32_upper[32 + 27] = 0x01;
    let mut w_uint64_upper = base_static_96;
    w_uint64_upper[32 + 23] = 0x01;
    let mut w_bytes20_right = base_static_96;
    w_bytes20_right[32 + 20] = 0x01;

    let mut overflowing = [0_u8; 192];
    overflowing[32] = 0x01;
    overflowing[63] = 96;

    let mut into_head = [0_u8; 192];
    into_head[63] = 32;

    let mut misaligned = [0_u8; 192];
    misaligned[63] = 97;

    let mut overlapping = [0_u8; 192];
    overlapping[31] = 96;
    overlapping[63] = 96;
    overlapping[95] = 0xFF;
    overlapping[127] = 2;
    overlapping[128..130].copy_from_slice(&[0x11, 0x22]);

    let mut out_of_order = [0_u8; 224];
    out_of_order[31] = 160;
    out_of_order[63] = 96;

    let mut forward_gap = [0_u8; 224];
    forward_gap[63] = 128;

    let cases = [
        (
            "partial_single_word_at_index_0",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD@v2",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&[0_u8; 17], DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 17,
            },
        ),
        (
            "partial_bytes64_two_word_head_at_index_1",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD@v2",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes64,
                            FieldDescriptor::Uint8,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&valid_head_96[..80], DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 48,
            },
        ),
        (
            "missing_dynamic_head_offset_word_at_index_2",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD@v2",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes64,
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
            build_decode_frame_payload(&valid_head_96, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 2,
                needed_bytes: 32,
                remaining_bytes: 0,
            },
        ),
        (
            "bool_value_byte_0x02",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bool_0x02, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bool,
            },
        ),
        (
            "bool_dirty_upper_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bool_upper, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bool,
            },
        ),
        (
            "uint8_dirty_upper_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint8_upper, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint8,
            },
        ),
        (
            "uint16_dirty_upper_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Uint16,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint16_upper, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint16,
            },
        ),
        (
            "uint32_dirty_upper_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Uint32,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint32_upper, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint32,
            },
        ),
        (
            "uint64_dirty_upper_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Uint64,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint64_upper, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint64,
            },
        ),
        (
            "bytes20_dirty_right_padding",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint256,
                            FieldDescriptor::Bytes20,
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bytes20_right, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes20,
            },
        ),
        (
            "overflowing_u256_offset",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&overflowing, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "offset_into_static_head",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&into_head, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "non_word_aligned_offset",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&misaligned, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "backward_overlapping_offset",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&overlapping, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "out_of_order_dynamic_offsets",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&out_of_order, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "forward_gap_offset",
            "BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&forward_gap, DecodeFramePayloadOverrides),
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
} // decode_frame_halts_at_lowest_index_static_head_truncation_static_word_padding_and_dynamic_offset_refusals
