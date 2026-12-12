//! Unit tests for ascending lowest-index `EvmAbiCodec::decode_frame` static-head truncation, static-word
//! canonical padding/domain, and dynamic head-offset refusals.

#![allow(clippy::expect_used, clippy::panic)]

use crate::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, FieldDescriptor, FieldFrameSchemaConstructorParamsOverrides,
    FieldKind, ICanonicalWordCodec, build_byte_length_bounds, build_decode_frame_params,
    build_decode_frame_payload, build_field_frame_schema,
};

use super::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};

/// Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending index when remaining static head bytes are fewer than 32 (or 64 for Bytes64).
/// Arrange: table of partial single-word head (17B), partial Bytes64 two-word head (80B), and missing dynamic offset head word (96B).
/// Act: invoke decode_frame on each truncated static head vector.
/// Assert: each case returns Err(CanonicalCodecError::TruncatedField) at its exact lowest offending index, needed_bytes, and remaining_bytes.
#[test]
fn decode_frame_halts_at_lowest_index_truncated_or_word_misaligned_static_head() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(4),
    });
    let mut valid_head_96 = vec![0_u8; 96];
    valid_head_96[31] = 1;
    valid_head_96[32..96].copy_from_slice(&[0x33_u8; 64]);

    let cases = [
        (
            "partial_single_word_at_index_0",
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
                descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64]),
                max_encoded_bytes: Some(256),
            }),
            vec![0_u8; 17],
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 17,
            },
        ),
        (
            "partial_bytes64_two_word_head_at_index_1",
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
                descriptors: Some(vec![
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint8,
                ]),
                max_encoded_bytes: Some(256),
            }),
            valid_head_96[..80].to_vec(),
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 48,
            },
        ),
        (
            "missing_dynamic_head_offset_word_at_index_2",
            build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
                descriptors: Some(vec![
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(bounds),
                ]),
                max_encoded_bytes: Some(256),
            }),
            valid_head_96,
            CanonicalCodecError::TruncatedField {
                index: 2,
                needed_bytes: 32,
                remaining_bytes: 0,
            },
        ),
    ];

    // Act & Assert
    for (case_name, schema, wire, expected_err) in cases {
        // Act
        let outcome = codec.decode_frame(
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(schema),
            }),
            build_decode_frame_payload(&wire, DecodeFramePayloadOverrides),
        );

        // Assert
        assert_eq!(outcome, Err(expected_err), "case failed: {case_name}");
    }
} // decode_frame_halts_at_lowest_index_truncated_or_word_misaligned_static_head

/// Covers: XA-01, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD
/// Contract: EvmAbiCodec::decode_frame halts at the lowest offending static index when Bool, Uint8..=Uint64, or Bytes20 padding/domain rules are violated.
/// Arrange: 7-case table of 3-field schemas [Uint256, <TargetDescriptor>, Bool] with valid index 0 and non-canonical words at both index 1 and index 2.
/// Act: invoke decode_frame on each 96-byte wire vector.
/// Assert: every case halts at lowest index 1 returning Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind }).
#[test]
fn decode_frame_halts_at_lowest_index_non_canonical_static_word_padding_or_bool_domain() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let specs = [
        (
            "bool_value_byte_0x02",
            FieldDescriptor::Bool,
            31_usize,
            0x02_u8,
            FieldKind::Bool,
        ),
        (
            "bool_dirty_upper_padding",
            FieldDescriptor::Bool,
            30_usize,
            0x01_u8,
            FieldKind::Bool,
        ),
        (
            "uint8_dirty_upper_padding",
            FieldDescriptor::Uint8,
            30_usize,
            0x01_u8,
            FieldKind::Uint8,
        ),
        (
            "uint16_dirty_upper_padding",
            FieldDescriptor::Uint16,
            29_usize,
            0x01_u8,
            FieldKind::Uint16,
        ),
        (
            "uint32_dirty_upper_padding",
            FieldDescriptor::Uint32,
            27_usize,
            0x01_u8,
            FieldKind::Uint32,
        ),
        (
            "uint64_dirty_upper_padding",
            FieldDescriptor::Uint64,
            23_usize,
            0x01_u8,
            FieldKind::Uint64,
        ),
        (
            "bytes20_dirty_right_padding",
            FieldDescriptor::Bytes20,
            20_usize,
            0x01_u8,
            FieldKind::Bytes20,
        ),
    ];

    // Act & Assert
    for (case_name, descriptor, dirty_byte_in_word, dirty_val, expected_kind) in specs {
        // Arrange
        let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Uint256,
                descriptor,
                FieldDescriptor::Bool,
            ]),
            max_encoded_bytes: Some(256),
        });
        let mut wire = [0_u8; 96];
        wire[..32].copy_from_slice(&[0xAA_u8; 32]);
        wire[32 + dirty_byte_in_word] = dirty_val;
        // Also corrupt index 2 so halting at lowest index 1 is non-incidental.
        wire[95] = 0xFF;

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
                kind: expected_kind,
            }),
            "case failed: {case_name}",
        );
    }
} // decode_frame_halts_at_lowest_index_non_canonical_static_word_padding_or_bool_domain

/// Covers: XA-01, CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET
/// Contract: EvmAbiCodec::decode_frame refuses overflowing U256, static-head, misaligned, backward/overlapping, out-of-order, and forward-gap dynamic offsets at the lowest offending index.
/// Arrange: 6-case table exercising all six non-canonical dynamic U256 offset classes across multi-dynamic 3-field schemas.
/// Act: invoke decode_frame on each wire vector.
/// Assert: every case returns Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes }) at the exact lowest offending index.
#[test]
fn decode_frame_halts_at_lowest_index_non_canonical_dynamic_head_offset() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(8),
    });
    let schema_bool_dyn_dyn =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bool,
                FieldDescriptor::Bytes(bounds),
                FieldDescriptor::Bytes(bounds),
            ]),
            max_encoded_bytes: Some(512),
        });
    let schema_dyn_dyn_bool =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![
                FieldDescriptor::Bytes(bounds),
                FieldDescriptor::Bytes(bounds),
                FieldDescriptor::Bool,
            ]),
            max_encoded_bytes: Some(512),
        });

    // Case 1: overflowing U256 offset at index 1 (and bad offset at index 2).
    let mut overflowing = vec![0_u8; 192];
    overflowing[32] = 0x01;
    overflowing[63] = 96;

    // Case 2: offset into static head (32 < 96) at index 1 (and bad offset at index 2).
    let mut into_head = vec![0_u8; 192];
    into_head[63] = 32;

    // Case 3: non-32-byte-word-aligned offset (97 != 96) at index 1.
    let mut misaligned = vec![0_u8; 192];
    misaligned[63] = 97;

    // Case 4: backward / overlapping offset on [Bytes, Bytes, Bool]: index 0 valid at 96 (len 2 -> 64B tail so tail_cursor = 160), index 1 aliases 96.
    let mut overlapping = vec![0_u8; 192];
    overlapping[31] = 96;
    overlapping[63] = 96;
    overlapping[95] = 0xFF; // index 2 also invalid Bool to prove lowest-index halting at index 1
    overlapping[127] = 2;
    overlapping[128..130].copy_from_slice(&[0x11, 0x22]);

    // Case 5: out-of-order dynamic offsets on [Bytes, Bytes, Bool]: index 0 points to 160, index 1 points to 96.
    let mut out_of_order = vec![0_u8; 224];
    out_of_order[31] = 160;
    out_of_order[63] = 96;

    // Case 6: forward-gap offset at index 1 (points to 128 when tail_cursor is 96).
    let mut forward_gap = vec![0_u8; 224];
    forward_gap[63] = 128;

    let cases = [
        (
            "overflowing_u256_offset",
            schema_bool_dyn_dyn.clone(),
            overflowing,
            1_usize,
        ),
        (
            "offset_into_static_head",
            schema_bool_dyn_dyn.clone(),
            into_head,
            1_usize,
        ),
        (
            "non_word_aligned_offset",
            schema_bool_dyn_dyn.clone(),
            misaligned,
            1_usize,
        ),
        (
            "backward_overlapping_offset",
            schema_dyn_dyn_bool.clone(),
            overlapping,
            1_usize,
        ),
        (
            "out_of_order_dynamic_offsets",
            schema_dyn_dyn_bool,
            out_of_order,
            0_usize,
        ),
        (
            "forward_gap_offset",
            schema_bool_dyn_dyn,
            forward_gap,
            1_usize,
        ),
    ];

    // Act & Assert
    for (case_name, schema, wire, expected_index) in cases {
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
                index: expected_index,
                kind: FieldKind::Bytes,
            }),
            "case failed: {case_name}",
        );
    }
} // decode_frame_halts_at_lowest_index_non_canonical_dynamic_head_offset
