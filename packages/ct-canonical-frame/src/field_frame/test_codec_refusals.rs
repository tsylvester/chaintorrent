//! Unit tests for ascending lowest-index `FieldFrameCodec::decode_frame` per-field refusals.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, FieldDescriptor, FieldFrameCodecConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, ICanonicalWordCodec,
    build_byte_length_bounds, build_decode_frame_params, build_decode_frame_payload,
    build_field_frame_codec, build_field_frame_schema,
};

/// Covers: CR-04, CR-09@v2, BRANCH-DECODE-LOWEST-INDEX-TRUNCATED-FIELD
/// Contract: decode_frame halts at the lowest offending index when remaining bytes lack the 1B tag, 4B Bytes prefix, or payload.
/// Arrange: 3-field schema [Bool, Bytes(1..=4), Uint32] with valid field 0 and three inputs truncated at field 1's tag, prefix, and payload.
/// Act: invoke decode_frame on all three truncated slices.
/// Assert: all three return Err(CanonicalCodecError::TruncatedField) at lowest index 1 with exact needed and remaining counts.
#[test]
fn decode_frame_halts_at_lowest_index_truncated_tag_length_prefix_or_value_payload() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(1),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Uint32,
        ]),
        max_encoded_bytes: Some(64),
    });
    let missing_tag = [0x00_u8, 0x03, 0x01, 0x00];
    let missing_prefix = [0x00_u8, 0x03, 0x01, 0x00, 0x0A, 0x00, 0x00];
    let missing_payload = [
        0x00_u8, 0x03, 0x01, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x03, 0xAA,
    ];

    // Act
    let tag_err = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&missing_tag, DecodeFramePayloadOverrides),
    );
    let prefix_err = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&missing_prefix, DecodeFramePayloadOverrides),
    );
    let payload_err = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&missing_payload, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        tag_err,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 1,
            remaining_bytes: 0
        })
    );
    assert_eq!(
        prefix_err,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 4,
            remaining_bytes: 2
        })
    );
    assert_eq!(
        payload_err,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 3,
            remaining_bytes: 1
        })
    );
} // decode_frame_halts_at_lowest_index_truncated_tag_length_prefix_or_value_payload

/// Covers: CR-04, CR-09@v2, BRANCH-DECODE-LOWEST-INDEX-UNKNOWN-WIRE-TAG
/// Contract: decode_frame halts at the lowest offending index whose 1-byte wire tag lies outside 0x01..=0x0A.
/// Arrange: 3-field schema [Bool, Uint8, Uint8] with valid field 0 and unrecognized tags 0x00 at index 1 and 0x0B at index 2.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::UnknownFieldTag { index: 1, wire_tag: 0x00 }).
#[test]
fn decode_frame_halts_at_lowest_index_unknown_wire_tag_outside_closed_range() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
        ]),
        max_encoded_bytes: Some(64),
    });
    let wire = [0x00_u8, 0x03, 0x01, 0x01, 0x00, 0x99, 0x0B, 0x88];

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
        Err(CanonicalCodecError::UnknownFieldTag {
            index: 1,
            wire_tag: 0x00
        })
    );
} // decode_frame_halts_at_lowest_index_unknown_wire_tag_outside_closed_range

/// Covers: CR-03, CR-04, CR-09@v2, BRANCH-DECODE-LOWEST-INDEX-KIND-MISMATCH
/// Contract: decode_frame halts at the lowest offending index whose recognized wire tag disagrees with schema.descriptors()[index].kind().
/// Arrange: 3-field schema [Bool, Uint32, Uint64] and wire bytes sending Bool at index 0, Uint8 (0x02) at index 1, and Bool (0x01) at index 2.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::FieldKindMismatch) reporting index 1, expected Uint32, actual Uint8.
#[test]
fn decode_frame_halts_at_lowest_index_recognized_wire_tag_kind_mismatch() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
        ]),
        max_encoded_bytes: Some(64),
    });
    let wire = [0x00_u8, 0x03, 0x01, 0x00, 0x02, 0x7F, 0x01, 0x01];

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
        Err(CanonicalCodecError::FieldKindMismatch {
            index: 1,
            expected_kind: FieldKind::Uint32,
            actual_kind: FieldKind::Uint8,
        })
    );
} // decode_frame_halts_at_lowest_index_recognized_wire_tag_kind_mismatch

/// Covers: CR-04, CR-09@v2, BRANCH-DECODE-LOWEST-INDEX-NON-CANONICAL-ENCODING
/// Contract: decode_frame halts at the lowest offending Bool index whose value byte lies outside {0x00, 0x01}.
/// Arrange: 3-field Bool schema with canonical 0x01 at index 0 and non-canonical 0x02 at index 1 and 0xFF at index 2.
/// Act: invoke decode_frame.
/// Assert: returns Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind: FieldKind::Bool }).
#[test]
fn decode_frame_halts_at_lowest_index_non_canonical_bool_byte() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
        ]),
        max_encoded_bytes: Some(64),
    });
    let wire = [0x00_u8, 0x03, 0x01, 0x01, 0x01, 0x02, 0x01, 0xFF];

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
        Err(CanonicalCodecError::NonCanonicalEncoding {
            index: 1,
            kind: FieldKind::Bool
        })
    );
} // decode_frame_halts_at_lowest_index_non_canonical_bool_byte

/// Covers: CR-03, CR-04, CR-09@v2, BRANCH-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS
/// Contract: decode_frame checks ByteLengthBounds ahead of reading or allocating actual_bytes and halts at the lowest offending index.
/// Arrange: 3-field schema [Bool, Bytes(2..=4), Bytes(2..=4)] where index 1 declares u32 length 99 with zero payload bytes after it.
/// Act: invoke decode_frame on the oversized-length wire slice and an under-min-length wire slice.
/// Assert: both return Err(CanonicalCodecError::FieldLengthOutOfBounds) at index 1 ahead of TruncatedField.
#[test]
fn decode_frame_halts_at_lowest_index_bytes_length_out_of_bounds_before_payload_read() {
    // Arrange
    let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let b2_4 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(b2_4),
            FieldDescriptor::Bytes(b2_4),
        ]),
        max_encoded_bytes: Some(64),
    });
    let over_wire = [0x00_u8, 0x03, 0x01, 0x01, 0x0A, 0x00, 0x00, 0x00, 99];
    let under_wire = [
        0x00_u8, 0x03, 0x01, 0x01, 0x0A, 0x00, 0x00, 0x00, 0x01, 0xAA, 0x0A, 0x00, 0x00, 0x00, 0x09,
    ];

    // Act
    let over_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&over_wire, DecodeFramePayloadOverrides),
    );
    let under_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&under_wire, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        over_outcome,
        Err(CanonicalCodecError::FieldLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 4,
            actual_bytes: 99,
        })
    );
    assert_eq!(
        under_outcome,
        Err(CanonicalCodecError::FieldLengthOutOfBounds {
            index: 1,
            min_bytes: 2,
            max_bytes: 4,
            actual_bytes: 1,
        })
    );
} // decode_frame_halts_at_lowest_index_bytes_length_out_of_bounds_before_payload_read
