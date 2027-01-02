//! Unit tests for `EvmAbiCodec::new`, `EvmAbiCodec::encode_frame`, and outer/complete `EvmAbiCodec::decode_frame` branches.

#![allow(clippy::expect_used, clippy::panic)]

use ct_canonical_frame::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, DecodeFrameSuccessReturn, EncodeFrameParamsOverrides,
    EncodeFramePayloadOverrides, EncodeFrameSuccessReturn, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldKind,
    FieldValue, ICanonicalWordCodec, build_byte_length_bounds, build_decode_frame_params,
    build_decode_frame_payload, build_encode_frame_params, build_encode_frame_payload,
    build_field_frame, build_field_frame_schema,
};

use super::{
    EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec,
    build_evm_abi_codec_constructor_params,
};

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-CODEC-NEW
/// Contract: EvmAbiCodec::new constructs a stateless deterministic 32-byte word EvmAbiCodec usable via &dyn ICanonicalWordCodec.
/// Arrange: typed EvmAbiCodecConstructorParams from build_evm_abi_codec_constructor_params and built EvmAbiCodec.
/// Act: construct EvmAbiCodec via EvmAbiCodec::new and invoke encode_frame through &dyn ICanonicalWordCodec.
/// Assert: EVM_ABI_WORD_BYTES equals 32, constructed codec equals built codec, and dynamic dispatch returns word-aligned Ok bytes.
#[test]
fn evm_abi_codec_new_constructs_stateless_deterministic_32_byte_word_codec() {
    // Arrange
    let params = build_evm_abi_codec_constructor_params(EvmAbiCodecConstructorParamsOverrides);
    let expected = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let default_frame = build_field_frame(FieldFrameConstructorParamsOverrides::default());

    // Act
    let constructed = EvmAbiCodec::new(params);
    let dyn_codec: &dyn ICanonicalWordCodec = &constructed;
    let encoded = dyn_codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides::default()),
        build_encode_frame_payload(&default_frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(EVM_ABI_WORD_BYTES, 32);
    assert_eq!(constructed, expected);
    let encoded_bytes = encoded
        .expect("default built frame encodes canonically")
        .bytes;
    assert!(encoded_bytes.len().is_multiple_of(EVM_ABI_WORD_BYTES));
} // evm_abi_codec_new_constructs_stateless_deterministic_32_byte_word_codec

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL, BRANCH-EVM-ABI-ENCODE-EXCEEDS-BYTE-LIMIT@v2
/// Contract: EvmAbiCodec::encode_frame delegates schema conformance to validate_field_frame ahead of serialization and refuses schema-valid frames whose checked 32-byte head-plus-tail ABI byte length exceeds schema.max_encoded_bytes().
/// Arrange: 4-case table pairing direct per-row schemas and frames for field-count mismatch, lowest-index FieldKind mismatch, lowest-index ByteLengthBounds violation, and 160-byte ABI output exceeding max_encoded_bytes 159.
/// Act: invoke encode_frame once per case.
/// Assert: each case returns Err with its exact expected CanonicalCodecError variant.
#[test]
fn encode_frame_refuses_schema_violations_and_abi_outputs_exceeding_byte_limit() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let cases = [
        (
            "field_count_mismatch",
            "BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL",
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint16,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![FieldValue::Uint16(7)]),
            }),
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 3,
                actual_fields: 1,
            },
        ),
        (
            "lowest_index_field_kind_mismatch",
            "BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL",
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint16,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint16(7),
                    FieldValue::Bool(true),
                    FieldValue::Uint8(9),
                ]),
            }),
            CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Bytes,
                actual_kind: FieldKind::Bool,
            },
        ),
        (
            "lowest_index_field_length_out_of_bounds",
            "BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL",
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Uint16,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    min_bytes: Some(2),
                                    max_bytes: Some(3),
                                },
                            )),
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint16(7),
                    FieldValue::Bytes(vec![0xAA]),
                    FieldValue::Bytes(vec![0xBB; 6]),
                ]),
            }),
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 3,
                actual_bytes: 1,
            },
        ),
        (
            "abi_output_exceeds_max_encoded_bytes",
            "BRANCH-EVM-ABI-ENCODE-EXCEEDS-BYTE-LIMIT@v2",
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bytes64,
                            FieldDescriptor::Bytes(build_byte_length_bounds(
                                ByteLengthBoundsOverrides {
                                    max_bytes: Some(4),
                                    ..Default::default()
                                },
                            )),
                        ]),
                        max_encoded_bytes: Some(159),
                    },
                )),
            }),
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Bytes64([0x55_u8; 64]),
                    FieldValue::Bytes(vec![0x01, 0x02, 0x03]),
                ]),
            }),
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 159,
                actual_bytes: 160,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, frame, expected_err)| {
            let outcome = codec.encode_frame(
                params,
                build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
            );
            (case_name, branch_tag, outcome, expected_err)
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
} // encode_frame_refuses_schema_violations_and_abi_outputs_exceeding_byte_limit

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-ENCODE-SUCCESS
/// Contract: EvmAbiCodec::encode_frame serializes canonical 32-byte static head words, 64-byte static Bytes64, left-aligned Bytes20, and dynamic U256 offsets/lengths/padded tails.
/// Arrange: 11-field schema covering all 10 FieldKind variants plus an empty dynamic Bytes slot at exact max_encoded_bytes 480 (15 * 32).
/// Act: invoke encode_frame on the 11-field frame.
/// Assert: encoded output equals the independently assembled 480-byte canonical 32-byte word EVM ABI tuple-sequence vector.
#[test]
fn encode_frame_serializes_canonical_32_byte_evm_abi_words_across_all_ten_field_kinds() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(480),
    });
    let mut bytes64_val = [0_u8; 64];
    bytes64_val[..32].copy_from_slice(&[0x44_u8; 32]);
    bytes64_val[32..].copy_from_slice(&[0x55_u8; 32]);
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint8(0x7F),
            FieldValue::Uint16(0x1234),
            FieldValue::Uint32(0x89AB_CDEF),
            FieldValue::Uint64(0x0102_0304_0506_0708),
            FieldValue::Uint256([0x11_u8; 32]),
            FieldValue::Bytes20([0x22_u8; 20]),
            FieldValue::Bytes32([0x33_u8; 32]),
            FieldValue::Bytes64(bytes64_val),
            FieldValue::Bytes(vec![0xDE, 0xAD, 0xBE]),
            FieldValue::Bytes(Vec::new()),
        ]),
    });

    let mut expected = vec![0_u8; 480];
    // Word 0 (0..32): Bool(true)
    expected[31] = 0x01;
    // Word 1 (32..64): Uint8(0x7F)
    expected[63] = 0x7F;
    // Word 2 (64..96): Uint16(0x1234)
    expected[94..96].copy_from_slice(&[0x12, 0x34]);
    // Word 3 (96..128): Uint32(0x89AB_CDEF)
    expected[124..128].copy_from_slice(&[0x89, 0xAB, 0xCD, 0xEF]);
    // Word 4 (128..160): Uint64(0x0102_0304_0506_0708)
    expected[152..160].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    // Word 5 (160..192): Uint256([0x11; 32])
    expected[160..192].copy_from_slice(&[0x11_u8; 32]);
    // Word 6 (192..224): Bytes20([0x22; 20]) left-aligned + 12 zero bytes
    expected[192..212].copy_from_slice(&[0x22_u8; 20]);
    // Word 7 (224..256): Bytes32([0x33; 32])
    expected[224..256].copy_from_slice(&[0x33_u8; 32]);
    // Words 8..10 (256..320): Bytes64 static two-word entry ([0x44; 32] then [0x55; 32])
    expected[256..288].copy_from_slice(&[0x44_u8; 32]);
    expected[288..320].copy_from_slice(&[0x55_u8; 32]);
    // Word 10 (320..352): dynamic offset for index 9 = static_head_bytes = 384 (0x0180)
    expected[350..352].copy_from_slice(&384_u16.to_be_bytes());
    // Word 11 (352..384): dynamic offset for index 10 = 384 + 64 = 448 (0x01C0)
    expected[382..384].copy_from_slice(&448_u16.to_be_bytes());
    // Word 12 (384..416): dynamic length for index 9 = 3
    expected[415] = 3;
    // Word 13 (416..448): right-zero-padded dynamic payload [0xDE, 0xAD, 0xBE, 0..0]
    expected[416..419].copy_from_slice(&[0xDE, 0xAD, 0xBE]);
    // Word 14 (448..480): dynamic length for index 10 = 0 (zero tail payload words follow)

    // Act
    let outcome = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(outcome, Ok(EncodeFrameSuccessReturn { bytes: expected }));
} // encode_frame_serializes_canonical_32_byte_evm_abi_words_across_all_ten_field_kinds

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-EXCEEDS-BYTE-LIMIT, BRANCH-EVM-ABI-DECODE-TRUNCATED-HEADER, BRANCH-EVM-ABI-DECODE-TRAILING-BYTES
/// Contract: EvmAbiCodec::decode_frame refuses untrusted wire slices exceeding schema.max_encoded_bytes() ahead of parsing, empty 0-byte wire slices lacking static_head_bytes, and unconsumed non-word-aligned or extra-word trailing bytes after tail_cursor.
/// Arrange: 4-case table pairing direct per-row built schemas with a 33-byte over-limit slice, an empty 0-byte slice under a 128-byte static-head schema, and canonical 128-byte frames extended by 5 fragment bytes and by 32 word bytes.
/// Act: invoke decode_frame once per case.
/// Assert: each case returns Err with its exact expected EncodedFrameExceedsLimit, TruncatedHeader, or TrailingBytes variant.
#[test]
fn decode_frame_refuses_oversized_empty_and_trailing_byte_wire_inputs() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let mut fragment_trailing = [0_u8; 133];
    fragment_trailing[31] = 1;
    fragment_trailing[63] = 64;
    fragment_trailing[95] = 2;
    fragment_trailing[96..98].copy_from_slice(&[0xAA, 0xBB]);
    fragment_trailing[128..133].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05]);

    let mut word_trailing = [0_u8; 160];
    word_trailing[31] = 1;
    word_trailing[63] = 64;
    word_trailing[95] = 2;
    word_trailing[96..98].copy_from_slice(&[0xAA, 0xBB]);

    let cases = [
        (
            "wire_input_exceeds_max_encoded_bytes",
            "BRANCH-EVM-ABI-DECODE-EXCEEDS-BYTE-LIMIT",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![FieldDescriptor::Bool]),
                        max_encoded_bytes: Some(32),
                    },
                )),
            }),
            build_decode_frame_payload(&[0xFF_u8; 33], DecodeFramePayloadOverrides),
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 32,
                actual_bytes: 33,
            },
        ),
        (
            "empty_wire_input_truncated_header",
            "BRANCH-EVM-ABI-DECODE-TRUNCATED-HEADER",
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(build_field_frame_schema(
                    FieldFrameSchemaConstructorParamsOverrides {
                        descriptors: Some(vec![
                            FieldDescriptor::Bool,
                            FieldDescriptor::Bytes64,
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
            build_decode_frame_payload(&[], DecodeFramePayloadOverrides),
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 128,
                actual_bytes: 0,
            },
        ),
        (
            "non_word_aligned_trailing_fragment",
            "BRANCH-EVM-ABI-DECODE-TRAILING-BYTES",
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
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&fragment_trailing, DecodeFramePayloadOverrides),
            CanonicalCodecError::TrailingBytes { trailing_bytes: 5 },
        ),
        (
            "extra_word_trailing_bytes",
            "BRANCH-EVM-ABI-DECODE-TRAILING-BYTES",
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
                        ]),
                        ..Default::default()
                    },
                )),
            }),
            build_decode_frame_payload(&word_trailing, DecodeFramePayloadOverrides),
            CanonicalCodecError::TrailingBytes { trailing_bytes: 32 },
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
} // decode_frame_refuses_oversized_empty_and_trailing_byte_wire_inputs

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-SUCCESS
/// Contract: EvmAbiCodec::decode_frame reconstructs a validated FieldFrame across all ten FieldKind variants when zero trailing bytes remain.
/// Arrange: independently assembled 512-byte (16 * 32) canonical EVM ABI vector covering all ten FieldKind variants including 0-byte and 33-byte dynamic Bytes.
/// Act: invoke decode_frame under the matching 11-field schema at exact max_encoded_bytes 512.
/// Assert: returns Ok(DecodeFrameSuccessReturn { frame }) equal to the expected 11-field FieldFrame.
#[test]
fn decode_frame_reconstructs_all_ten_field_kinds_from_canonical_32_byte_evm_abi_words() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(40),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(512),
    });

    let mut bytes64_val = [0_u8; 64];
    bytes64_val[..32].copy_from_slice(&[0x81_u8; 32]);
    bytes64_val[32..].copy_from_slice(&[0x82_u8; 32]);
    let dyn_second = vec![0x9A_u8; 33];

    let mut wire = vec![0_u8; 512];
    // Word 0: Bool(false) -> all zero
    // Word 1: Uint8(0xFE)
    wire[63] = 0xFE;
    // Word 2: Uint16(0xCAFE)
    wire[94..96].copy_from_slice(&[0xCA, 0xFE]);
    // Word 3: Uint32(0x1020_3040)
    wire[124..128].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
    // Word 4: Uint64(0xAABB_CCDD_1122_3344)
    wire[152..160].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44]);
    // Word 5: Uint256([0x51; 32])
    wire[160..192].copy_from_slice(&[0x51_u8; 32]);
    // Word 6: Bytes20([0x61; 20]) left-aligned
    wire[192..212].copy_from_slice(&[0x61_u8; 20]);
    // Word 7: Bytes32([0x71; 32])
    wire[224..256].copy_from_slice(&[0x71_u8; 32]);
    // Words 8..10: Bytes64
    wire[256..288].copy_from_slice(&[0x81_u8; 32]);
    wire[288..320].copy_from_slice(&[0x82_u8; 32]);
    // Word 10: dynamic offset for index 9 (empty Bytes) = 384 (0x0180)
    wire[350..352].copy_from_slice(&384_u16.to_be_bytes());
    // Word 11: dynamic offset for index 10 (33B Bytes) = 384 + 32 = 416 (0x01A0)
    wire[382..384].copy_from_slice(&416_u16.to_be_bytes());
    // Word 12 (384..416): dynamic length for index 9 = 0
    // Word 13 (416..448): dynamic length for index 10 = 33
    wire[447] = 33;
    // Words 14..16 (448..512): 33 payload bytes + 31 right-zero-padding bytes
    wire[448..481].copy_from_slice(&dyn_second);

    let expected_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(false),
            FieldValue::Uint8(0xFE),
            FieldValue::Uint16(0xCAFE),
            FieldValue::Uint32(0x1020_3040),
            FieldValue::Uint64(0xAABB_CCDD_1122_3344),
            FieldValue::Uint256([0x51_u8; 32]),
            FieldValue::Bytes20([0x61_u8; 20]),
            FieldValue::Bytes32([0x71_u8; 32]),
            FieldValue::Bytes64(bytes64_val),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(dyn_second),
        ]),
    });

    // Act
    let outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&wire, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        outcome,
        Ok(DecodeFrameSuccessReturn {
            frame: expected_frame,
        })
    );
} // decode_frame_reconstructs_all_ten_field_kinds_from_canonical_32_byte_evm_abi_words
