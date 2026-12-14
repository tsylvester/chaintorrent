//! Unit tests for `Canonical512WordCodec::new`, `Canonical512WordCodec::encode_frame`, and outer/complete
//! `Canonical512WordCodec::decode_frame` branches.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    ByteLengthBoundsOverrides, Canonical512WordCodec,
    Canonical512WordCodecConstructorParamsOverrides, CanonicalCodecError,
    DecodeFrameParamsOverrides, DecodeFramePayloadOverrides, DecodeFrameSuccessReturn,
    EncodeFrameParamsOverrides, EncodeFramePayloadOverrides, EncodeFrameSuccessReturn,
    FieldDescriptor, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, ICanonicalWordCodec,
    QRVM_WORD_BYTES, build_byte_length_bounds, build_canonical_512_word_codec,
    build_canonical_512_word_codec_constructor_params, build_decode_frame_params,
    build_decode_frame_payload, build_encode_frame_params, build_encode_frame_payload,
    build_field_frame, build_field_frame_schema,
};

/// Covers: XA-01@v2, CR-09@v2, BS33, BRANCH-WORD512-CODEC-NEW
/// Contract: Canonical512WordCodec::new constructs a stateless deterministic 64-byte word codec usable via &dyn ICanonicalWordCodec.
/// Arrange: typed Canonical512WordCodecConstructorParams, built Canonical512WordCodec, and default built FieldFrame.
/// Act: construct Canonical512WordCodec via Canonical512WordCodec::new and invoke encode_frame through &dyn ICanonicalWordCodec.
/// Assert: QRVM_WORD_BYTES equals 64, constructed codec equals built codec, and encoded output is a multiple of 64 bytes.
#[test]
fn canonical_512_word_codec_new_constructs_stateless_deterministic_64_byte_word_codec() {
    // Arrange
    let params = build_canonical_512_word_codec_constructor_params(
        Canonical512WordCodecConstructorParamsOverrides,
    );
    let expected = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let default_frame = build_field_frame(FieldFrameConstructorParamsOverrides::default());

    // Act
    let constructed = Canonical512WordCodec::new(params);
    let dyn_codec: &dyn ICanonicalWordCodec = &constructed;
    let encoded = dyn_codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides::default()),
        build_encode_frame_payload(&default_frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(QRVM_WORD_BYTES, 64);
    assert_eq!(constructed, expected);
    let bytes = encoded
        .expect("default built frame encodes canonically")
        .bytes;
    assert!(bytes.len().is_multiple_of(QRVM_WORD_BYTES));
} // canonical_512_word_codec_new_constructs_stateless_deterministic_64_byte_word_codec

/// Covers: CR-03, CR-04, CR-09@v2, BS33, BRANCH-WORD512-ENCODE-VALIDATION-REFUSAL
/// Contract: Canonical512WordCodec::encode_frame delegates schema conformance to validate_field_frame ahead of 64-byte serialization.
/// Arrange: 3-field schema [Uint16, Bytes(2..=3), Bytes(2..=3)] with count-mismatch, multi-index kind-mismatch, and multi-index length-violation frames.
/// Act: invoke encode_frame on all three schema-violating frames.
/// Assert: returns exact FieldCountMismatch, lowest-index FieldKindMismatch at index 1, and lowest-index FieldLengthOutOfBounds at index 1.
#[test]
fn word512_encode_frame_propagates_validate_field_frame_count_kind_and_length_refusals() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let b2_3 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(3),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(b2_3),
            FieldDescriptor::Bytes(b2_3),
        ]),
        max_encoded_bytes: Some(512),
    });
    let count_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Uint16(7)]),
    });
    let kind_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Uint16(7),
            FieldValue::Bool(true),
            FieldValue::Uint8(9),
        ]),
    });
    let len_bad = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Uint16(7),
            FieldValue::Bytes(vec![0xAA]),
            FieldValue::Bytes(vec![0xBB; 8]),
        ]),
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
            expected_fields: 3,
            actual_fields: 1,
        })
    );
    assert_eq!(
        kind_res,
        Err(CanonicalCodecError::FieldKindMismatch {
            index: 1,
            expected_kind: FieldKind::Bytes,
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
} // word512_encode_frame_propagates_validate_field_frame_count_kind_and_length_refusals

/// Covers: XA-01@v2, CR-04, CR-09@v2, BS33, BRANCH-WORD512-ENCODE-EXCEEDS-BYTE-LIMIT
/// Contract: Canonical512WordCodec::encode_frame refuses schema-valid frames whose 64-byte head-plus-tail byte length exceeds schema.max_encoded_bytes().
/// Arrange: 2-field schema [Bytes64, Bytes(0..=4)] (canonical length = 64 + 64 + 64 + 64 = 256 bytes for 3-byte Bytes) with max_encoded_bytes 255.
/// Act: invoke encode_frame on [Bytes64([0x55; 64]), Bytes(vec![1, 2, 3])].
/// Assert: returns Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes: 255, actual_bytes: 256 }).
#[test]
fn word512_encode_frame_refuses_serialized_output_exceeding_schema_max_encoded_bytes() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(255),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bytes64([0x55_u8; 64]),
            FieldValue::Bytes(vec![0x01, 0x02, 0x03]),
        ]),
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
            max_encoded_bytes: 255,
            actual_bytes: 256,
        })
    );
} // word512_encode_frame_refuses_serialized_output_exceeding_schema_max_encoded_bytes

/// Covers: XA-01@v2, CR-03, CR-09@v2, BS33, BRANCH-WORD512-ENCODE-SUCCESS
/// Contract: Canonical512WordCodec::encode_frame writes 64-byte right-aligned BE integers, left-aligned Bytes20/Bytes32, exact 64B Bytes64, and sequential dynamic-tail Bytes words.
/// Arrange: 11-field schema covering all 10 FieldKind variants plus an empty dynamic Bytes slot at exact max_encoded_bytes 896 (14 * 64).
/// Act: invoke encode_frame on the 11-field frame.
/// Assert: encoded output equals the independently assembled 896-byte canonical 512-bit word representation.
#[test]
fn word512_encode_frame_writes_canonical_64_byte_words_across_all_ten_field_kinds() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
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
        max_encoded_bytes: Some(896),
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
            FieldValue::Bytes(Vec::new()),
        ]),
    });

    let mut expected = vec![0_u8; 896];
    expected[63] = 0x01; // Word 0: Bool(true)
    expected[127] = 0x7F; // Word 1: Uint8
    expected[190..192].copy_from_slice(&0x1234_u16.to_be_bytes()); // Word 2: Uint16
    expected[252..256].copy_from_slice(&0x89AB_CDEF_u32.to_be_bytes()); // Word 3: Uint32
    expected[312..320].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes()); // Word 4: Uint64
    expected[352..384].copy_from_slice(&[0x11_u8; 32]); // Word 5: Uint256 right-aligned in 32..64
    expected[384..404].copy_from_slice(&[0x22_u8; 20]); // Word 6: Bytes20 left-aligned in 0..20
    expected[448..480].copy_from_slice(&[0x33_u8; 32]); // Word 7: Bytes32 left-aligned in 0..32
    expected[512..576].copy_from_slice(&[0x44_u8; 64]); // Word 8: Bytes64 exact 64 bytes
    expected[632..640].copy_from_slice(&704_u64.to_be_bytes()); // Word 9: dynamic offset = 11 * 64 = 704
    expected[696..704].copy_from_slice(&832_u64.to_be_bytes()); // Word 10: dynamic offset = 704 + 128 = 832
    expected[760..768].copy_from_slice(&3_u64.to_be_bytes()); // Word 11: length = 3
    expected[768..771].copy_from_slice(&[0xDE, 0xAD, 0xBE]); // Word 12: right-zero-padded 64B data
    // Word 13 (832..896): length = 0 for empty Bytes

    // Act
    let outcome = codec.encode_frame(
        build_encode_frame_params(EncodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(outcome, Ok(EncodeFrameSuccessReturn { bytes: expected }));
} // word512_encode_frame_writes_canonical_64_byte_words_across_all_ten_field_kinds

/// Covers: XA-01@v2, CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-EXCEEDS-BYTE-LIMIT
/// Contract: Canonical512WordCodec::decode_frame refuses untrusted wire slices exceeding schema.max_encoded_bytes() ahead of header parsing.
/// Arrange: 1-field Bool schema with max_encoded_bytes 32 and a 33-byte slice filled with 0xFF.
/// Act: invoke decode_frame on the 33-byte slice.
/// Assert: returns Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes: 32, actual_bytes: 33 }).
#[test]
fn word512_decode_frame_refuses_wire_input_exceeding_schema_max_encoded_bytes_ahead_of_parsing() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(32),
    });

    // Act
    let outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&[0xFF_u8; 33], DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes: 32,
            actual_bytes: 33,
        })
    );
} // word512_decode_frame_refuses_wire_input_exceeding_schema_max_encoded_bytes_ahead_of_parsing

/// Covers: CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-TRUNCATED-HEADER
/// Contract: Canonical512WordCodec::decode_frame refuses inputs shorter than QRVM_WORD_BYTES (64) with TruncatedHeader.
/// Arrange: 1-field Bool schema with max_encoded_bytes 256 and empty (&[]) plus 63-byte wire slices.
/// Act: invoke decode_frame on both truncated header inputs.
/// Assert: returns TruncatedHeader { needed_bytes: 64, actual_bytes: 0 } and { needed_bytes: 64, actual_bytes: 63 }.
#[test]
fn word512_decode_frame_refuses_inputs_shorter_than_one_64_byte_qrvm_word() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(256),
    });

    // Act
    let empty_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&[], DecodeFramePayloadOverrides),
    );
    let short_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&[0_u8; 63], DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 64,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        short_outcome,
        Err(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 64,
            actual_bytes: 63,
        })
    );
} // word512_decode_frame_refuses_inputs_shorter_than_one_64_byte_qrvm_word

/// Covers: CR-04, CR-09@v2, BS33, BRANCH-WORD512-DECODE-TRAILING-BYTES
/// Contract: Canonical512WordCodec::decode_frame refuses unconsumed trailing bytes past the canonical frame end.
/// Arrange: 1-field Bool schema and valid 64-byte frame extended by 7 bytes and by 64 zero bytes.
/// Act: invoke decode_frame on both extended wire slices.
/// Assert: returns TrailingBytes { trailing_bytes: 7 } and TrailingBytes { trailing_bytes: 64 }.
#[test]
fn word512_decode_frame_refuses_unconsumed_trailing_bytes() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(256),
    });
    let mut frag = vec![0_u8; 71];
    frag[63] = 1;
    let word_extra = vec![0_u8; 128];

    // Act
    let frag_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&frag, DecodeFramePayloadOverrides),
    );
    let word_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&word_extra, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        frag_outcome,
        Err(CanonicalCodecError::TrailingBytes { trailing_bytes: 7 })
    );
    assert_eq!(
        word_outcome,
        Err(CanonicalCodecError::TrailingBytes { trailing_bytes: 64 })
    );
} // word512_decode_frame_refuses_unconsumed_trailing_bytes

/// Covers: XA-01@v2, CR-03, CR-09@v2, BS33, BRANCH-WORD512-DECODE-SUCCESS
/// Contract: Canonical512WordCodec::decode_frame reconstructs a validated FieldFrame across all ten FieldKind variants when zero trailing bytes remain.
/// Arrange: independently assembled 960-byte (15 * 64) canonical 512-bit word vector covering all ten FieldKind variants including 0-byte and 65-byte dynamic Bytes.
/// Act: invoke decode_frame under the matching 11-field schema at exact max_encoded_bytes 960.
/// Assert: returns Ok(DecodeFrameSuccessReturn { frame }) equal to the expected 11-field FieldFrame.
#[test]
fn word512_decode_frame_reconstructs_all_ten_field_kinds_from_canonical_64_byte_words() {
    // Arrange
    let codec = build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(70),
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
        max_encoded_bytes: Some(960),
    });
    let dyn_payload = vec![0x9A_u8; 65];
    let mut wire = vec![0_u8; 960];
    wire[127] = 0xFE;
    wire[190..192].copy_from_slice(&0xCAFE_u16.to_be_bytes());
    wire[252..256].copy_from_slice(&0x1020_3040_u32.to_be_bytes());
    wire[312..320].copy_from_slice(&0xAABB_CCDD_1122_3344_u64.to_be_bytes());
    wire[352..384].copy_from_slice(&[0x51_u8; 32]);
    wire[384..404].copy_from_slice(&[0x61_u8; 20]);
    wire[448..480].copy_from_slice(&[0x71_u8; 32]);
    wire[512..576].copy_from_slice(&[0x81_u8; 64]);
    wire[632..640].copy_from_slice(&704_u64.to_be_bytes());
    wire[696..704].copy_from_slice(&768_u64.to_be_bytes());
    wire[824..832].copy_from_slice(&65_u64.to_be_bytes());
    wire[832..897].copy_from_slice(&dyn_payload);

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
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(dyn_payload),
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
} // word512_decode_frame_reconstructs_all_ten_field_kinds_from_canonical_64_byte_words
