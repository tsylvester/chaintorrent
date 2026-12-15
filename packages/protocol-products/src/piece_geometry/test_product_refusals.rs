//! Unit tests for `PieceGeometryProduct::decode_receipt` form-mismatch, wire-codec, and ordered domain-conformance
//! refusal branches.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use canonical_codec::evm_abi::{EvmAbiCodecConstructorParamsOverrides, build_evm_abi_codec};
use canonical_codec::field_frame::{
    CanonicalCodecError, EncodeFrameParamsOverrides, EncodeFramePayloadOverrides, FieldDescriptor,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, ICanonicalWordCodec,
    build_encode_frame_params, build_encode_frame_payload, build_field_frame,
    build_field_frame_codec, build_field_frame_schema,
};

use super::mock_proptest_group::{prepend_v1_tag, prepend_wire_tag};
use super::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, CounterLayout,
    DecodePieceGeometryReceiptParamsOverrides, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
    PIECE_GEOMETRY_MAX_ENCODED_BYTES, PieceGeometryError, PieceGeometryForm, PieceGeometryProduct,
    build_decode_piece_geometry_receipt_params,
};

/// Covers: XA-01@v2, BRANCH-DECODE-GEOMETRY-FORM-MISMATCH, BRANCH-DECODE-GEOMETRY-EMPTY-ENCODING, BRANCH-DECODE-GEOMETRY-UNSUPPORTED-VERSION, BRANCH-DECODE-GEOMETRY-CODEC-REFUSAL@v2
/// Contract: PieceGeometryProduct::decode_receipt refuses mismatched PieceGeometryForm before touching encoding, refuses empty and unsupported-version encodings, and carries CanonicalCodecError unchanged on wire framing or padding violations.
/// Arrange: form-mismatched empty-wire PieceGeometryProduct, empty product, unsupported-version product, V1 FieldFrame over-limit (194-byte) product, and V1 EVM ABI dirty-padding product.
/// Act: invoke decode_receipt on each product.
/// Assert: mismatched form returns PieceGeometryFormMismatch, empty/bad-version return EmptyProductEncoding/UnsupportedEncodingVersion, and wire corruptions return PieceGeometryError::CanonicalCodec with recoverable Error::source.
#[test]
fn piece_geometry_product_decode_receipt_refuses_form_mismatch_and_canonical_codec_errors() {
    // Arrange
    let form_ff = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let form_abi = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let mismatched = PieceGeometryProduct {
        form: form_ff,
        encoding: Vec::new(),
    };
    let empty_ff = PieceGeometryProduct {
        form: form_ff,
        encoding: Vec::new(),
    };
    let bad_ver_ff = PieceGeometryProduct {
        form: form_ff,
        encoding: prepend_wire_tag(9_u8, &[0_u8; 41]),
    };
    let over_limit = PieceGeometryProduct {
        form: form_ff,
        encoding: prepend_v1_tag(vec![0_u8; PIECE_GEOMETRY_MAX_ENCODED_BYTES]),
    };
    let mut abi_words = [0_u8; 192];
    abi_words[30] = 0x01;
    abi_words[31] = 0x01;
    let dirty_abi = PieceGeometryProduct {
        form: form_abi,
        encoding: prepend_v1_tag(abi_words.to_vec()),
    };

    // Act
    let mismatch_out = mismatched.decode_receipt(build_decode_piece_geometry_receipt_params(
        DecodePieceGeometryReceiptParamsOverrides {
            accepted_form: Some(form_abi),
        },
    ));
    let empty_out = empty_ff.decode_receipt(build_decode_piece_geometry_receipt_params(
        DecodePieceGeometryReceiptParamsOverrides {
            accepted_form: Some(form_ff),
        },
    ));
    let bad_ver_out = bad_ver_ff.decode_receipt(build_decode_piece_geometry_receipt_params(
        DecodePieceGeometryReceiptParamsOverrides {
            accepted_form: Some(form_ff),
        },
    ));
    let over_limit_out = over_limit.decode_receipt(build_decode_piece_geometry_receipt_params(
        DecodePieceGeometryReceiptParamsOverrides {
            accepted_form: Some(form_ff),
        },
    ));
    let dirty_abi_out = dirty_abi.decode_receipt(build_decode_piece_geometry_receipt_params(
        DecodePieceGeometryReceiptParamsOverrides {
            accepted_form: Some(form_abi),
        },
    ));

    // Assert
    assert_eq!(
        mismatch_out,
        Err(PieceGeometryError::PieceGeometryFormMismatch {
            expected_form: form_abi,
            actual_form: form_ff,
        })
    );
    assert_eq!(empty_out, Err(PieceGeometryError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_out,
        Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag: 9 })
    );
    let expected_limit = CanonicalCodecError::EncodedFrameExceedsLimit {
        max_encoded_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES - 1,
        actual_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
    };
    let over_err = over_limit_out.expect_err("193-byte inner frame must fail limit check");
    assert_eq!(
        over_err,
        PieceGeometryError::CanonicalCodec(expected_limit.clone())
    );
    assert_eq!(
        over_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&expected_limit)
    );
    assert_eq!(
        dirty_abi_out,
        Err(PieceGeometryError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Uint8,
            }
        ))
    );
} // piece_geometry_product_decode_receipt_refuses_form_mismatch_and_canonical_codec_errors

/// Covers: CR-01@v2, CR-06@v2, XA-01@v2, BRANCH-DECODE-GEOMETRY-UNKNOWN-COUNTER-LAYOUT@v2, BRANCH-DECODE-GEOMETRY-COUNTER-LAYOUT-MISMATCH@v2, BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2, BRANCH-DECODE-GEOMETRY-UINT256-OVERFLOW@v2, BRANCH-DECODE-GEOMETRY-EXTENT-EXCEEDS-MAX@v2, BRANCH-DECODE-GEOMETRY-PIECE-COUNT-MISMATCH@v2, BRANCH-DECODE-GEOMETRY-GROUP-COUNT-MISMATCH@v2
/// Contract: PieceGeometryProduct::decode_receipt enforces counter-layout wire-code admission, form layout match, piece/group size and multiple checks ahead of TwoFiftySix/ceiling checks, and piece_count ahead of group_count.
/// Arrange: table of 11 V1-prefixed canonical 6-field frames across FieldFrame and EvmAbi forms exercising each domain refusal and ordered guard precedence.
/// Act: wrap each canonical frame in PieceGeometryProduct under its form and invoke decode_receipt.
/// Assert: every case returns the exact expected PieceGeometryError variant.
#[test]
fn piece_geometry_product_decode_receipt_enforces_ordered_domain_conformance_checks() {
    // Arrange
    let ff_codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let abi_codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let dyn_ff: &dyn ICanonicalWordCodec = &ff_codec;
    let dyn_abi: &dyn ICanonicalWordCodec = &abi_codec;
    let form_u256_64 = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let form_u64_96 = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let schema_u256 = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint256,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ]),
        max_encoded_bytes: Some(PIECE_GEOMETRY_MAX_ENCODED_BYTES - 1),
    });
    let schema_u64 = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ]),
        max_encoded_bytes: Some(PIECE_GEOMETRY_MAX_ENCODED_BYTES - 1),
    });

    let mut non_zero_upper = [0_u8; 32];
    non_zero_upper[15] = 0x01;
    let mut over_64_64 = [0_u8; 32];
    over_64_64[16..32].copy_from_slice(&(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1).to_be_bytes());
    let zero_u256 = [0_u8; 32];
    let mut two_pieces_u256 = [0_u8; 32];
    two_pieces_u256[16..32].copy_from_slice(&32_768_u128.to_be_bytes());

    let cases = [
        // BRANCH-DECODE-GEOMETRY-UNKNOWN-COUNTER-LAYOUT@v2
        (
            "unknown_layout_code_zero_precedes_bad_piece_size",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(0),
                    FieldValue::Uint32(0),
                    FieldValue::Uint32(0),
                    FieldValue::Uint256(non_zero_upper),
                    FieldValue::Uint64(9),
                    FieldValue::Uint64(9),
                ]),
            }),
            PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 0 },
        ),
        // BRANCH-DECODE-GEOMETRY-COUNTER-LAYOUT-MISMATCH@v2
        (
            "wire_layout_disagrees_with_form_layout",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(2),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint256(zero_u256),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::CounterLayoutMismatch {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2
        (
            "piece_size_below_min",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(8_192),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint256(zero_u256),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 8_192,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2
        (
            "piece_size_not_power_of_two",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(24_576),
                    FieldValue::Uint32(49_152),
                    FieldValue::Uint256(zero_u256),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::PieceSizeNotPowerOfTwo {
                actual_bytes: 24_576,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2
        (
            "group_size_below_min",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(16_368),
                    FieldValue::Uint256(zero_u256),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::PieceGroupSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 16_368,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2
        (
            "group_size_not_block_aligned",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(16_385),
                    FieldValue::Uint256(zero_u256),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::PieceGroupSizeNotBlockAligned {
                block_bytes: 16,
                actual_bytes: 16_385,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2
        (
            "group_not_piece_multiple_precedes_uint256_overflow",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(32_768),
                    FieldValue::Uint32(49_152),
                    FieldValue::Uint256(non_zero_upper),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::PieceGroupNotPieceMultiple {
                piece_size_bytes: 32_768,
                piece_group_size_bytes: 49_152,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-UINT256-OVERFLOW@v2
        (
            "uint256_upper_128_bits_non_zero",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint256(non_zero_upper),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::Uint256ExtentOverflow {
                upper_be_bytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            },
        ),
        // BRANCH-DECODE-GEOMETRY-EXTENT-EXCEEDS-MAX@v2
        (
            "extent_exceeds_64_64_ceiling",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint256(over_64_64),
                    FieldValue::Uint64(0),
                    FieldValue::Uint64(0),
                ]),
            }),
            PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                actual_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-PIECE-COUNT-MISMATCH@v2
        (
            "piece_count_mismatch_precedes_group_count_mismatch",
            form_u256_64,
            dyn_ff,
            &schema_u256,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(1),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES * 2),
                    FieldValue::Uint256(two_pieces_u256),
                    FieldValue::Uint64(99),
                    FieldValue::Uint64(99),
                ]),
            }),
            PieceGeometryError::PieceCountMismatch {
                expected_piece_count: 2,
                actual_piece_count: 99,
            },
        ),
        // BRANCH-DECODE-GEOMETRY-GROUP-COUNT-MISMATCH@v2
        (
            "group_count_mismatch_evm_abi_96_32",
            form_u64_96,
            dyn_abi,
            &schema_u64,
            build_field_frame(FieldFrameConstructorParamsOverrides {
                fields: Some(vec![
                    FieldValue::Uint8(2),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES),
                    FieldValue::Uint32(MIN_PIECE_SIZE_BYTES * 2),
                    FieldValue::Uint64(
                        u64::try_from(AES_CTR_96_32_MAX_ADDRESSABLE_BYTES).expect("fits u64"),
                    ),
                    FieldValue::Uint64(1_u64 << 22),
                    FieldValue::Uint64((1_u64 << 21) + 1),
                ]),
            }),
            PieceGeometryError::GroupCountMismatch {
                expected_group_count: 1_u64 << 21,
                actual_group_count: (1_u64 << 21) + 1,
            },
        ),
    ];

    for (case_name, form, codec, schema, frame, expected_err) in cases {
        let encoding = prepend_v1_tag(
            codec
                .encode_frame(
                    build_encode_frame_params(EncodeFrameParamsOverrides {
                        schema: Some(schema.clone()),
                    }),
                    build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
                )
                .expect("test frame encodes canonically")
                .bytes,
        );
        let product = PieceGeometryProduct { form, encoding };

        // Act
        let outcome = product.decode_receipt(build_decode_piece_geometry_receipt_params(
            DecodePieceGeometryReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ));

        // Assert
        assert_eq!(outcome, Err(expected_err), "case {case_name}");
    }
} // piece_geometry_product_decode_receipt_enforces_ordered_domain_conformance_checks
