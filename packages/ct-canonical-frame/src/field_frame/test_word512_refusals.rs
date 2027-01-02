//! Unit tests for ascending lowest-index `Canonical512WordCodec::decode_frame` per-field refusals.

#![allow(clippy::expect_used, clippy::panic)]

use super::FieldDescriptor::{
    Bool, Bytes, Bytes20, Bytes32, Bytes64, Uint8, Uint16, Uint32, Uint64, Uint256,
};
use super::{
    ByteLengthBoundsOverrides, Canonical512WordCodecConstructorParamsOverrides,
    CanonicalCodecError, DecodeFrameParamsOverrides, DecodeFramePayloadOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, ICanonicalWordCodec,
    build_byte_length_bounds, build_canonical_512_word_codec, build_decode_frame_params,
    build_decode_frame_payload, build_field_frame_schema,
};

/// Covers: CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD
/// Contract: Canonical512WordCodec::decode_frame halts at the lowest offending index when head word, 64B dynamic length word, or 64B-padded data words are truncated.
/// Arrange: 3-case table covering partial head word at index 1 (96B), partial dynamic length word at index 1 (224B), and partial multi-word dynamic data at index 1 (320B for 65B payload) with direct per-row built schemas.
/// Act: invoke decode_frame once per case.
/// Assert: each case returns Err(CanonicalCodecError::TruncatedField) at lowest index 1 with exact needed_bytes and remaining_bytes.
#[test]
fn word512_decode_frame_halts_at_lowest_index_truncated_head_length_or_padded_data_words() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);

    let mut trunc_len = vec![0_u8; 224];
    trunc_len[63] = 1;
    trunc_len[120..128].copy_from_slice(&192_u64.to_be_bytes());

    let mut trunc_data = vec![0_u8; 320];
    trunc_data[63] = 1;
    trunc_data[120..128].copy_from_slice(&192_u64.to_be_bytes());
    trunc_data[248..256].copy_from_slice(&65_u64.to_be_bytes());

    let cases = [
        (
            "partial_head_word_at_index_1",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bool, Uint64, Bytes32]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&[0_u8; 96], DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 32,
            },
        ),
        (
            "partial_dynamic_length_word_at_index_1",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(1),
                                max_bytes: Some(80),
                            })),
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(1),
                                max_bytes: Some(80),
                            })),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&trunc_len, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 32,
            },
        ),
        (
            "partial_multi_word_dynamic_data_at_index_1",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(1),
                                max_bytes: Some(80),
                            })),
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(1),
                                max_bytes: Some(80),
                            })),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&trunc_data, DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 128,
                remaining_bytes: 64,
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
} // word512_decode_frame_halts_at_lowest_index_truncated_head_length_or_padded_data_words

/// Covers: XA-01@v2, CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING
/// Contract: Canonical512WordCodec::decode_frame halts at the lowest offending index on non-canonical 512-bit static or dynamic-tail padding and non-sequential dynamic offsets.
/// Arrange: 13-case table covering Bool domain/padding, Uint8..=Uint256 leading padding, Bytes20/Bytes32 trailing padding, and Bytes high-offset, non-sequential-offset, high-length, and trailing-data padding at index 1 (with index 2 also corrupted).
/// Act: invoke decode_frame once per case.
/// Assert: every case returns Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind }) at lowest index 1.
#[test]
fn word512_decode_frame_halts_at_lowest_index_non_canonical_static_or_dynamic_padding() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);

    let mut base_static = [0_u8; 192];
    base_static[191] = 0xFF;
    let mut w_bool_0x02 = base_static;
    w_bool_0x02[64 + 63] = 2;
    let mut w_bool_high_pad = base_static;
    w_bool_high_pad[64 + 62] = 1;
    let mut w_uint8_high_pad = base_static;
    w_uint8_high_pad[64 + 62] = 1;
    let mut w_uint16_high_pad = base_static;
    w_uint16_high_pad[64 + 61] = 1;
    let mut w_uint32_high_pad = base_static;
    w_uint32_high_pad[64 + 59] = 1;
    let mut w_uint64_high_pad = base_static;
    w_uint64_high_pad[64 + 55] = 1;
    let mut w_uint256_high_pad = base_static;
    w_uint256_high_pad[64 + 31] = 1;
    let mut w_bytes20_right_pad = base_static;
    w_bytes20_right_pad[64 + 20] = 1;
    let mut w_bytes32_right_pad = base_static;
    w_bytes32_right_pad[64 + 32] = 1;

    let mut base_dyn = [0_u8; 320];
    base_dyn[63] = 1;
    base_dyn[120..128].copy_from_slice(&192_u64.to_be_bytes());
    base_dyn[191] = 0xFF; // index 2 also corrupted Bool
    base_dyn[248..256].copy_from_slice(&3_u64.to_be_bytes());
    base_dyn[256..259].copy_from_slice(&[0x11, 0x22, 0x33]);

    let mut dirty_offset_high = base_dyn;
    dirty_offset_high[64] = 1;
    let mut non_seq_offset = base_dyn;
    non_seq_offset[120..128].copy_from_slice(&256_u64.to_be_bytes());
    let mut dirty_len_high = base_dyn;
    dirty_len_high[192] = 1;
    let mut dirty_data_pad = base_dyn;
    dirty_data_pad[319] = 0x80;

    let cases = [
        (
            "bool_0x02",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Bool, Bool]),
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
            "bool_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Bool, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bool_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bool,
            },
        ),
        (
            "uint8_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Uint8, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint8_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint8,
            },
        ),
        (
            "uint16_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Uint16, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint16_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint16,
            },
        ),
        (
            "uint32_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Uint32, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint32_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint32,
            },
        ),
        (
            "uint64_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Uint64, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint64_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint64,
            },
        ),
        (
            "uint256_high_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Uint256, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_uint256_high_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Uint256,
            },
        ),
        (
            "bytes20_right_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Bytes20, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bytes20_right_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes20,
            },
        ),
        (
            "bytes32_right_pad",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![Bytes64, Bytes32, Bool]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&w_bytes32_right_pad, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes32,
            },
        ),
        (
            "dirty_offset_high_bytes",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&dirty_offset_high, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "non_sequential_offset",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&non_seq_offset, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "dirty_length_high_bytes",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&dirty_len_high, DecodeFramePayloadOverrides),
            CanonicalCodecError::NonCanonicalEncoding {
                index: 1,
                kind: FieldKind::Bytes,
            },
        ),
        (
            "dirty_data_right_padding",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides::default(),
                            )),
                            Bool,
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&dirty_data_pad, DecodeFramePayloadOverrides),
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
} // word512_decode_frame_halts_at_lowest_index_non_canonical_static_or_dynamic_padding

/// Covers: CR-03, CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS
/// Contract: Canonical512WordCodec::decode_frame checks ByteLengthBounds ahead of reading payload bytes and halts at the lowest offending index.
/// Arrange: 2-case table over 3-field schemas [Bool, Bytes(2..=4), Bytes(2..=4)] with over-max length 99 (zero data bytes after length word) and under-min length 1.
/// Act: invoke decode_frame once per case.
/// Assert: both cases return Err(CanonicalCodecError::FieldLengthOutOfBounds) at lowest index 1 ahead of TruncatedField.
#[test]
fn word512_decode_frame_halts_at_lowest_index_bytes_length_out_of_bounds_before_payload_read() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let mut over_wire = [0_u8; 256];
    over_wire[63] = 1;
    over_wire[120..128].copy_from_slice(&192_u64.to_be_bytes());
    over_wire[248..256].copy_from_slice(&99_u64.to_be_bytes());

    let mut under_wire = [0_u8; 384];
    under_wire[63] = 1;
    under_wire[120..128].copy_from_slice(&192_u64.to_be_bytes());
    under_wire[184..192].copy_from_slice(&320_u64.to_be_bytes());
    under_wire[248..256].copy_from_slice(&1_u64.to_be_bytes());
    under_wire[256] = 0xAA;
    under_wire[376..384].copy_from_slice(&9_u64.to_be_bytes());

    let cases = [
        (
            "over_max_bytes_at_index_1",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(2),
                                max_bytes: Some(4),
                            })),
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(2),
                                max_bytes: Some(4),
                            })),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&over_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 99,
            },
        ),
        (
            "under_min_bytes_at_index_1",
            "BRANCH-WORD512-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            Bool,
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(2),
                                max_bytes: Some(4),
                            })),
                            Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                                min_bytes: Some(2),
                                max_bytes: Some(4),
                            })),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&under_wire, DecodeFramePayloadOverrides),
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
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
} // word512_decode_frame_halts_at_lowest_index_bytes_length_out_of_bounds_before_payload_read
