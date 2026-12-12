//! Unit tests for ascending lowest-index `EvmAbiCodec::decode_frame` dynamic-length, dynamic-bounds,
//! dynamic-tail-truncation, and dynamic-tail-padding refusals.

#![allow(clippy::expect_used, clippy::panic)]

use crate::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, FieldDescriptor, FieldFrameSchemaConstructorParamsOverrides,
    FieldKind, ICanonicalWordCodec, build_byte_length_bounds, build_decode_frame_params,
    build_decode_frame_payload, build_field_frame_schema,
};

use super::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending index when fewer than 32 bytes remain at tail_cursor for a dynamic Bytes length word.
/// Arrange: [Bool, Bytes(0..=4), Bytes(0..=4)] truncated with 16 bytes at tail_cursor 96, and [Bytes(0..=4), Bool] truncated at 48 bytes (0 bytes at tail_cursor 64).
/// Act: invoke decode_frame on both truncated dynamic-length wire vectors.
/// Assert: returns TruncatedField { index: 1, needed_bytes: 32, remaining_bytes: 16 } and { index: 0, needed_bytes: 32, remaining_bytes: 0 }.
#[test]
fn decode_frame_halts_at_lowest_index_truncated_dynamic_length_word() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(4),
    });
    let three_field_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(256),
    });
    let mut partial_len_wire = vec![0_u8; 112];
    partial_len_wire[31] = 1;
    partial_len_wire[63] = 96;
    partial_len_wire[95] = 0; // index 2 also invalid offset

    let two_field_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(bounds), FieldDescriptor::Bool]),
        max_encoded_bytes: Some(256),
    });
    let mut before_tail_wire = vec![0_u8; 48];
    before_tail_wire[31] = 64;

    // Act
    let partial_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(three_field_schema),
        }),
        build_decode_frame_payload(&partial_len_wire, DecodeFramePayloadOverrides),
    );
    let before_tail_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(two_field_schema),
        }),
        build_decode_frame_payload(&before_tail_wire, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        partial_outcome,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 32,
            remaining_bytes: 16,
        })
    );
    assert_eq!(
        before_tail_outcome,
        Err(CanonicalCodecError::TruncatedField {
            index: 0,
            needed_bytes: 32,
            remaining_bytes: 0,
        })
    );
} // decode_frame_halts_at_lowest_index_truncated_dynamic_length_word

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-LENGTH
/// Contract: EvmAbiCodec::decode_frame refuses U256 dynamic length words with non-zero upper bytes in word[0..28] ahead of bounds checks or allocation.
/// Arrange: 3-field schema [Bool, Bytes(0..=8), Bytes(0..=8)] where index 1 carries canonical offset 96 and length word with word[27] = 0x01 (exceeding u32::MAX), and index 2 is also invalid.
/// Act: invoke decode_frame on the 128-byte slice (carrying zero tail data bytes after index 1's length word).
/// Assert: halts at lowest index 1 with Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind: FieldKind::Bytes }).
#[test]
fn decode_frame_halts_at_lowest_index_non_canonical_u256_dynamic_length_exceeding_u32_max() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(8),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ]),
        max_encoded_bytes: Some(256),
    });
    let mut wire = vec![0_u8; 128];
    wire[31] = 1;
    wire[63] = 96;
    wire[95] = 0; // index 2 also invalid
    wire[96 + 27] = 0x01; // non-zero upper byte in word[0..28]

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
            kind: FieldKind::Bytes,
        })
    );
} // decode_frame_halts_at_lowest_index_non_canonical_u256_dynamic_length_exceeding_u32_max

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS
/// Contract: EvmAbiCodec::decode_frame checks ByteLengthBounds ahead of reading or allocating tail bytes and halts at the lowest offending index.
/// Arrange: 3-field schema [Bool, Bytes(2..=4), Bytes(2..=4)] with an over-max length 99 (zero tail bytes after length word) and an under-min length 1 (with index 2 also out-of-bounds).
/// Act: invoke decode_frame on both wire vectors.
/// Assert: both return Err(CanonicalCodecError::FieldLengthOutOfBounds) at lowest index 1 ahead of TruncatedField.
#[test]
fn decode_frame_halts_at_lowest_index_dynamic_length_out_of_bounds_before_tail_read() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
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
        max_encoded_bytes: Some(256),
    });

    let mut over_wire = vec![0_u8; 128];
    over_wire[31] = 1;
    over_wire[63] = 96;
    over_wire[95] = 0; // index 2 also invalid
    over_wire[127] = 99; // 99 > max_bytes 4, with 0 tail data bytes after byte 128

    let mut under_wire = vec![0_u8; 192];
    under_wire[31] = 1;
    under_wire[63] = 96;
    under_wire[95] = 160;
    under_wire[127] = 1; // 1 < min_bytes 2 at index 1
    under_wire[128] = 0xAA;
    under_wire[191] = 9; // 9 > max_bytes 4 at index 2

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
} // decode_frame_halts_at_lowest_index_dynamic_length_out_of_bounds_before_tail_read

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending index when remaining tail bytes after the length word are fewer than actual_bytes.div_ceil(32) * 32.
/// Arrange: 3-field schema [Bool, Bytes(1..=40), Bytes(1..=8)] with unpadded 3-byte tail (3 < 32) and partial 2-word tail for 33-byte payload (48 < 64), while index 2 is also invalid.
/// Act: invoke decode_frame on both truncated dynamic-tail wire vectors.
/// Assert: returns TruncatedField { index: 1, needed_bytes: 32, remaining_bytes: 3 } and { index: 1, needed_bytes: 64, remaining_bytes: 48 }.
#[test]
fn decode_frame_halts_at_lowest_index_truncated_or_unpadded_dynamic_tail() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let b1_40 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(1),
        max_bytes: Some(40),
    });
    let b1_8 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(1),
        max_bytes: Some(8),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(b1_40),
            FieldDescriptor::Bytes(b1_8),
        ]),
        max_encoded_bytes: Some(512),
    });

    let mut unpadded_wire = vec![0_u8; 131];
    unpadded_wire[31] = 1;
    unpadded_wire[63] = 96;
    unpadded_wire[95] = 0; // index 2 also invalid
    unpadded_wire[127] = 3;
    unpadded_wire[128..131].copy_from_slice(&[0xDE, 0xAD, 0xBE]);

    let mut multi_word_trunc = vec![0_u8; 176];
    multi_word_trunc[31] = 1;
    multi_word_trunc[63] = 96;
    multi_word_trunc[95] = 0; // index 2 also invalid
    multi_word_trunc[127] = 33;
    multi_word_trunc[128..161].copy_from_slice(&[0xAB_u8; 33]);

    // Act
    let unpadded_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema.clone()),
        }),
        build_decode_frame_payload(&unpadded_wire, DecodeFramePayloadOverrides),
    );
    let multi_word_outcome = codec.decode_frame(
        build_decode_frame_params(DecodeFrameParamsOverrides {
            schema: Some(schema),
        }),
        build_decode_frame_payload(&multi_word_trunc, DecodeFramePayloadOverrides),
    );

    // Assert
    assert_eq!(
        unpadded_outcome,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 32,
            remaining_bytes: 3,
        })
    );
    assert_eq!(
        multi_word_outcome,
        Err(CanonicalCodecError::TruncatedField {
            index: 1,
            needed_bytes: 64,
            remaining_bytes: 48,
        })
    );
} // decode_frame_halts_at_lowest_index_truncated_or_unpadded_dynamic_tail

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-PADDING
/// Contract: EvmAbiCodec::decode_frame refuses non-zero trailing right-padding bytes in the final 32-byte dynamic tail word at the lowest offending index.
/// Arrange: 3-field schema [Bool, Bytes(1..=36), Bytes(1..=8)] where index 0 is valid Bool(true) and both index 1 (3-byte Bytes) and index 2 (2-byte Bytes) carry non-zero tail padding bytes.
/// Act: invoke decode_frame on the 224-byte wire vector.
/// Assert: halts at lowest index 1 with Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind: FieldKind::Bytes }).
#[test]
fn decode_frame_halts_at_lowest_index_non_zero_dynamic_tail_right_padding() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let b1_36 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(1),
        max_bytes: Some(36),
    });
    let b1_8 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(1),
        max_bytes: Some(8),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(b1_36),
            FieldDescriptor::Bytes(b1_8),
        ]),
        max_encoded_bytes: Some(512),
    });

    let mut wire = vec![0_u8; 224];
    wire[31] = 1; // index 0 Bool(true)
    wire[63] = 96; // index 1 offset = 96
    wire[95] = 160; // index 2 offset = 160
    wire[127] = 3; // index 1 length = 3
    wire[128..131].copy_from_slice(&[0x11, 0x22, 0x33]);
    wire[159] = 0x80; // dirty right-padding byte at end of index 1's 32-byte tail word
    wire[191] = 2; // index 2 length = 2
    wire[192..194].copy_from_slice(&[0x44, 0x55]);
    wire[194] = 0xFF; // dirty right-padding byte in index 2 as well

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
            kind: FieldKind::Bytes,
        })
    );
} // decode_frame_halts_at_lowest_index_non_zero_dynamic_tail_right_padding
