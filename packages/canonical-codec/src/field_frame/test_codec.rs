//! Unit tests for `FieldFrameCodec::new`, `FieldFrameCodec::encode_frame`, and `FieldFrameCodec::decode_frame`.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, DecodeFrameSuccessReturn, EncodeFrameParamsOverrides,
    EncodeFramePayloadOverrides, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrameCodec,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, ICanonicalWordCodec,
    build_byte_length_bounds, build_decode_frame_params, build_decode_frame_payload,
    build_encode_frame_params, build_encode_frame_payload, build_field_frame,
    build_field_frame_codec, build_field_frame_codec_constructor_params, build_field_frame_schema,
};

/// Covers: XA-01@v2, CR-09@v2, BRANCH-CODEC-NEW
/// Contract: FieldFrameCodec::new constructs a stateless deterministic FieldFrameCodec value equal to built instances.
/// Arrange: typed FieldFrameCodecConstructorParams from build_field_frame_codec_constructor_params.
/// Act: construct FieldFrameCodec via FieldFrameCodec::new and compare against build_field_frame_codec.
/// Assert: both codec instances are equal and usable through &dyn ICanonicalWordCodec.
#[test]
fn field_frame_codec_new_constructs_stateless_deterministic_codec() {
    // Arrange
    let params =
        build_field_frame_codec_constructor_params(FieldFrameCodecConstructorParamsOverrides);
    let expected = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);

    // Act
    let constructed = FieldFrameCodec::new(params);
    let dyn_codec: &dyn ICanonicalWordCodec = &constructed;
    let encoded = dyn_codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides::default()),
        build_encode_frame_payload(
            &build_field_frame(FieldFrameConstructorParamsOverrides::default()),
            EncodeFramePayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(constructed, expected);
    assert!(encoded.is_ok());
} // field_frame_codec_new_constructs_stateless_deterministic_codec

/// Covers: CR-03, CR-04, CR-09@v2, BRANCH-ENCODE-VALIDATION-REFUSAL
/// Contract: FieldFrameCodec::encode_frame delegates schema validation ahead of byte serialization and surfaces exact refusals.
/// Arrange: 2-field schema [Uint16, Bytes(2..=3)] with a 1-field frame, a kind-mismatch frame, and an over-bounds Bytes frame.
/// Act: call encode_frame on all three invalid frames.
/// Assert: returns FieldCountMismatch, lowest-index FieldKindMismatch, and lowest-index FieldLengthOutOfBounds unchanged.
#[test]
fn encode_frame_propagates_validate_field_frame_count_kind_and_length_refusals() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let b2_3 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(3),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint16, FieldDescriptor::Bytes(b2_3)]),
        max_encoded_bytes: Some(128),
    });
    let count_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint16(1)]),
    });
    let kind_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true), FieldValue::Bytes(vec![1; 9])]),
    });
    let len_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint16(7), FieldValue::Bytes(vec![0xAA])]),
    });

    // Act
    let count_res = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_encode_frame_payload(&count_bad, EncodeFramePayloadOverrides),
    );
    let kind_res = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_encode_frame_payload(&kind_bad, EncodeFramePayloadOverrides),
    );
    let len_res = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_encode_frame_payload(&len_bad, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        count_res,
        Err(CanonicalCodecError::FieldCountMismatch {
            expected_fields: 2,
            actual_fields: 1
        })
    );
    assert_eq!(
        kind_res,
        Err(CanonicalCodecError::FieldKindMismatch {
            index: 0,
            expected_kind: FieldKind::Uint16,
            actual_kind: FieldKind::Bool,
        })
    );
    assert_eq!(
        len_res,
        Err(CanonicalCodecError::FieldLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 3,
            actual_bytes: 1,
        })
    );
} // encode_frame_propagates_validate_field_frame_count_kind_and_length_refusals

/// Covers: CR-03, CR-04, CR-09@v2, BRANCH-ENCODE-EXCEEDS-BYTE-LIMIT
/// Contract: FieldFrameCodec::encode_frame refuses schema-valid frames whose canonical byte length exceeds schema.max_encoded_bytes().
/// Arrange: 1-field Uint32 schema (canonical encoded size = 2 header + 1 tag + 4 value = 7 bytes) with max_encoded_bytes 6.
/// Act: invoke encode_frame on FieldValue::Uint32(0x0102_0304).
/// Assert: returns Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes: 6, actual_bytes: 7 }).
#[test]
fn encode_frame_refuses_serialized_output_exceeding_schema_max_encoded_bytes() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint32]),
        max_encoded_bytes: Some(6),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint32(0x0102_0304)]),
    });

    // Act
    let outcome = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes: 6,
            actual_bytes: 7,
        })
    );
} // encode_frame_refuses_serialized_output_exceeding_schema_max_encoded_bytes

/// Covers: XA-01@v2, CR-03, CR-09@v2, BRANCH-ENCODE-SUCCESS
/// Contract: FieldFrameCodec::encode_frame writes exact 2-byte BE count, per-index tags 0x01..=0x0A, and canonical BE payloads.
/// Arrange: 10-field all-kind schema at exact byte limit 183 and a 10-field frame exercising every variant.
/// Act: invoke encode_frame on the 10-field frame.
/// Assert: encoded byte vector matches the exact independently assembled 183-byte wire representation.
#[test]
fn encode_frame_writes_canonical_big_endian_tagged_bytes_across_all_ten_field_kinds() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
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
        ]),
        max_encoded_bytes: Some(183),
    });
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
            FieldValue::Bytes64([0x44_u8; 64]),
            FieldValue::Bytes(vec![0xDE, 0xAD, 0xBE]),
        ]),
    });
    let mut expected = vec![
        0x00, 0x0A, // u16 BE count = 10
        0x01, 0x01, // Bool(true)
        0x02, 0x7F, // Uint8
        0x03, 0x12, 0x34, // Uint16 BE
        0x04, 0x89, 0xAB, 0xCD, 0xEF, // Uint32 BE
        0x05, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // Uint64 BE
    ];
    expected.push(0x06);
    expected.extend_from_slice(&[0x11_u8; 32]);
    expected.push(0x07);
    expected.extend_from_slice(&[0x22_u8; 20]);
    expected.push(0x08);
    expected.extend_from_slice(&[0x33_u8; 32]);
    expected.push(0x09);
    expected.extend_from_slice(&[0x44_u8; 64]);
    expected.extend_from_slice(&[0x0A, 0x00, 0x00, 0x00, 0x03, 0xDE, 0xAD, 0xBE]);

    // Act
    let outcome = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(outcome, Ok(EncodeFrameSuccessReturn { bytes: expected }));
} // encode_frame_writes_canonical_big_endian_tagged_bytes_across_all_ten_field_kinds

/// Covers: XA-01@v2, CR-04, CR-09@v2, BRANCH-DECODE-EXCEEDS-BYTE-LIMIT
/// Contract: FieldFrameCodec::decode_frame refuses oversized untrusted byte slices ahead of header or field parsing.
/// Arrange: 1-field Bool schema with max_encoded_bytes 1 (even shorter than a 2-byte header) and a 2-byte wire slice.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes: 1, actual_bytes: 2 }).
#[test]
fn decode_frame_refuses_wire_input_exceeding_schema_max_encoded_bytes_before_header_parse() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(1),
    });

    // Act
    let outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&[0x00, 0x00], DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes: 1,
            actual_bytes: 2,
        })
    );
} // decode_frame_refuses_wire_input_exceeding_schema_max_encoded_bytes_before_header_parse

/// Covers: CR-04, CR-09@v2, BRANCH-DECODE-TRUNCATED-HEADER
/// Contract: FieldFrameCodec::decode_frame refuses 0-byte and 1-byte inputs shorter than the 2-byte u16 header.
/// Arrange: 1-field Bool schema with max_encoded_bytes 32 and empty (&[]) plus 1-byte (&[0x00]) payloads.
/// Act: invoke decode_frame on both truncated headers.
/// Assert: returns TruncatedHeader { needed_bytes: 2, actual_bytes: 0 } and { needed_bytes: 2, actual_bytes: 1 }.
#[test]
fn decode_frame_refuses_zero_and_one_byte_truncated_headers() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(32),
    });

    // Act
    let empty_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&[], DecodeFramePayloadOverrides),
    );
    let one_byte_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&[0x00], DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 2,
            actual_bytes: 0
        })
    );
    assert_eq!(
        one_byte_outcome,
        Err(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 2,
            actual_bytes: 1
        })
    );
} // decode_frame_refuses_zero_and_one_byte_truncated_headers

/// Covers: CR-03, CR-04, CR-09@v2, BRANCH-DECODE-FIELD-COUNT-MISMATCH
/// Contract: FieldFrameCodec::decode_frame refuses mismatched 2-byte header field count ahead of per-index tag parsing.
/// Arrange: 2-field schema [Bool, Uint8] and wire bytes [0x00, 0x05, 0xFF] carrying header count 5 and unknown tag 0xFF.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::FieldCountMismatch { expected_fields: 2, actual_fields: 5 }).
#[test]
fn decode_frame_refuses_header_field_count_mismatch_ahead_of_per_index_parsing() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint8]),
        max_encoded_bytes: Some(64),
    });

    // Act
    let outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&[0x00, 0x05, 0xFF], DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::FieldCountMismatch {
            expected_fields: 2,
            actual_fields: 5
        })
    );
} // decode_frame_refuses_header_field_count_mismatch_ahead_of_per_index_parsing

/// Covers: CR-04, CR-09@v2, BRANCH-DECODE-TRAILING-BYTES
/// Contract: decode_frame refuses unconsumed trailing bytes remaining after all schema.field_count() fields decode validly.
/// Arrange: 1-field Uint16 schema and valid 5-byte frame [0x00, 0x01, 0x03, 0xAB, 0xCD] followed by 3 trailing bytes.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::TrailingBytes { trailing_bytes: 3 }).
#[test]
fn decode_frame_refuses_unconsumed_trailing_bytes() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint16]),
        max_encoded_bytes: Some(64),
    });
    let wire = [0x00_u8, 0x01, 0x03, 0xAB, 0xCD, 0x00, 0x01, 0x02];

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
        Err(CanonicalCodecError::TrailingBytes { trailing_bytes: 3 })
    );
} // decode_frame_refuses_unconsumed_trailing_bytes

/// Covers: XA-01@v2, CR-03, CR-09@v2, BRANCH-DECODE-SUCCESS
/// Contract: decode_frame reconstructs a validated FieldFrame across all ten FieldKind variants when zero trailing bytes remain.
/// Arrange: independently constructed 181-byte canonical wire vector for all ten field kinds (including 1-byte dynamic Bytes) and matching schema.
/// Act: invoke decode_frame on the 181-byte slice.
/// Assert: returns Ok(DecodeFrameSuccessReturn { frame }) matching the expected 10-field FieldFrame.
#[test]
fn decode_frame_reconstructs_all_ten_field_kinds_from_canonical_wire_bytes() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(8),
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
        ]),
        max_encoded_bytes: Some(181),
    });
    let mut wire = vec![
        0x00, 0x0A, 0x01, 0x00, 0x02, 0xFE, 0x03, 0xCA, 0xFE, 0x04, 0x10, 0x20, 0x30, 0x40, 0x05,
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
    ];
    wire.push(0x06);
    wire.extend_from_slice(&[0x51_u8; 32]);
    wire.push(0x07);
    wire.extend_from_slice(&[0x61_u8; 20]);
    wire.push(0x08);
    wire.extend_from_slice(&[0x71_u8; 32]);
    wire.push(0x09);
    wire.extend_from_slice(&[0x81_u8; 64]);
    wire.extend_from_slice(&[0x0A, 0x00, 0x00, 0x00, 0x01, 0x99]);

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
            FieldValue::Bytes64([0x81_u8; 64]),
            FieldValue::Bytes(vec![0x99]),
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
            frame: expected_frame
        })
    );
} // decode_frame_reconstructs_all_ten_field_kinds_from_canonical_wire_bytes
