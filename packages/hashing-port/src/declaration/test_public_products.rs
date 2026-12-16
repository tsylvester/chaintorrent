//! Unit tests proving canonical `V1` encoding and receipt-decoding contracts across [`HashingByteInputProduct`] and
//! [`HashingSliceRangeProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES;

use super::{
    DecodeHashingByteInputParamsOverrides, DecodeHashingSliceRangeParamsOverrides,
    HashingBoundedField, HashingByteInputFormOverrides, HashingByteInputProduct,
    HashingByteInputProductConstructorParamsOverrides, HashingByteInputRole,
    HashingByteInputViewOverrides, HashingDeclarationError, HashingEncodingVersion,
    HashingIdentifierCategory, HashingSliceRangeFormOverrides, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParamsOverrides, HashingSliceRangeViewOverrides,
    MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
    MAX_HASHING_SLICE_RANGE_ENCODED_BYTES, build_decode_hashing_byte_input_params,
    build_decode_hashing_slice_range_params, build_hashing_byte_input_form,
    build_hashing_byte_input_product, build_hashing_byte_input_product_constructor_params,
    build_hashing_byte_input_view, build_hashing_slice_range_form,
    build_hashing_slice_range_product_constructor_params, build_hashing_slice_range_view,
};

/// Covers: CR-02, PR-02, BRANCH-BYTE-INPUT-ENCODE-REFUSAL, BRANCH-BYTE-INPUT-ENCODE-SUCCESS, BRANCH-BYTE-INPUT-DECODE-PRECHECK-REFUSAL, BRANCH-BYTE-INPUT-DECODE-FRAME-REFUSAL, BRANCH-BYTE-INPUT-DECODE-SUCCESS
/// Contract: HashingByteInputProduct round-trips 0-byte and bounded payloads and refuses over-ceiling bounds, role mismatches, empty/over-ceiling/bad-version prechecks, and malformed V1 frames.
/// Arrange: valid 0-byte and non-empty byte-input products alongside encode-refusal and decode precheck/frame corruption tables.
/// Act: invoke HashingByteInputProduct::try_new and decode_receipt across all cases.
/// Assert: valid products round-trip identically and every invalid encode or corrupted V1 frame returns its exact HashingDeclarationError.
#[test]
fn byte_input_product_round_trips_and_refuses_precheck_and_frame_violations() {
    // Arrange
    let zero_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::ClaimSetTranscript),
        max_payload_bytes: Some(0),
    });
    let zero_params = build_hashing_byte_input_product_constructor_params(
        HashingByteInputProductConstructorParamsOverrides {
            form: Some(zero_form),
            view: Some(build_hashing_byte_input_view(
                HashingByteInputViewOverrides {
                    input_role: Some(HashingByteInputRole::ClaimSetTranscript),
                    payload_bytes: Some(Vec::new()),
                },
            )),
        },
    );
    let over_max_u32 = u32::try_from(MAX_HASHING_PUBLIC_INPUT_BYTES + 1).expect("bound fits u32");
    let encode_refusals = [
        (
            "max_payload_exceeds_ceiling",
            build_hashing_byte_input_product_constructor_params(
                HashingByteInputProductConstructorParamsOverrides {
                    form: Some(build_hashing_byte_input_form(
                        HashingByteInputFormOverrides {
                            input_role: Some(HashingByteInputRole::DomainMessage),
                            max_payload_bytes: Some(over_max_u32),
                        },
                    )),
                    view: None,
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                actual_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES + 1,
            },
        ),
        (
            "role_mismatch",
            build_hashing_byte_input_product_constructor_params(
                HashingByteInputProductConstructorParamsOverrides {
                    form: Some(zero_form),
                    view: Some(build_hashing_byte_input_view(
                        HashingByteInputViewOverrides {
                            input_role: Some(HashingByteInputRole::EncryptedPayload),
                            payload_bytes: Some(Vec::new()),
                        },
                    )),
                },
            ),
            HashingDeclarationError::ViewDoesNotMatchForm,
        ),
        (
            "payload_exceeds_form_max",
            build_hashing_byte_input_product_constructor_params(
                HashingByteInputProductConstructorParamsOverrides {
                    form: Some(zero_form),
                    view: Some(build_hashing_byte_input_view(
                        HashingByteInputViewOverrides {
                            input_role: Some(HashingByteInputRole::ClaimSetTranscript),
                            payload_bytes: Some(vec![0x01]),
                        },
                    )),
                },
            ),
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes: 0,
                actual_bytes: 1,
            },
        ),
    ];

    let base_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::HeaderSidecar),
        max_payload_bytes: Some(8),
    });
    let sidecar_params = build_hashing_byte_input_product_constructor_params(
        HashingByteInputProductConstructorParamsOverrides {
            form: Some(base_form),
            view: Some(build_hashing_byte_input_view(
                HashingByteInputViewOverrides {
                    input_role: Some(HashingByteInputRole::HeaderSidecar),
                    payload_bytes: Some(vec![0xA1, 0xB2, 0xC3]),
                },
            )),
        },
    );
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let over_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::HeaderSidecar),
        max_payload_bytes: Some(over_max_u32),
    });
    let mut over_form_header = vec![v1, HashingByteInputRole::HeaderSidecar.wire_code()];
    over_form_header.extend_from_slice(&over_max_u32.to_le_bytes());
    over_form_header.extend_from_slice(&0_u32.to_le_bytes());

    let decode_refusals = vec![
        (
            "form_mismatch",
            zero_form,
            build_hashing_byte_input_product(Default::default()),
            HashingDeclarationError::FormDescriptorMismatch,
        ),
        (
            "empty_encoding",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: Vec::new(),
            },
            HashingDeclarationError::EmptyCanonicalEncoding,
        ),
        (
            "over_encoded_ceiling",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1; MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES + 1],
            },
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES + 1,
            },
        ),
        (
            "unsupported_zero_version",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![0_u8, 1, 2, 3],
            },
            HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: 0_u8,
            },
        ),
        (
            "truncated_v1_header",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1, 3, 0, 0],
            },
            HashingDeclarationError::TruncatedCanonicalFrame {
                minimum_bytes: 10,
                actual_bytes: 4,
            },
        ),
        (
            "unknown_role_wire_code",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1, 99_u8, 8, 0, 0, 0, 0, 0, 0, 0],
            },
            HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::ByteInputRole,
                unrecognized_wire_code: 99_u8,
            },
        ),
        (
            "mismatched_header_role",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1, 1_u8, 8, 0, 0, 0, 0, 0, 0, 0],
            },
            HashingDeclarationError::EncodedHeaderTagMismatch,
        ),
        (
            "header_max_exceeds_family_ceiling",
            over_form,
            HashingByteInputProduct {
                form: over_form,
                canonical_bytes: over_form_header,
            },
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                actual_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES + 1,
            },
        ),
        (
            "declared_payload_exceeds_max",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1, 3_u8, 8, 0, 0, 0, 9, 0, 0, 0],
            },
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes: 8,
                actual_bytes: 9,
            },
        ),
        (
            "trailing_byte_mismatch",
            base_form,
            HashingByteInputProduct {
                form: base_form,
                canonical_bytes: vec![v1, 3_u8, 8, 0, 0, 0, 0, 0, 0, 0, 0xFF],
            },
            HashingDeclarationError::PayloadByteLengthMismatch {
                expected_bytes: 10,
                actual_bytes: 11,
            },
        ),
    ];

    // Act
    let zero_prod = HashingByteInputProduct::try_new(zero_params).expect("0-byte product encodes");
    let zero_decoded = zero_prod
        .decode_receipt(build_decode_hashing_byte_input_params(
            DecodeHashingByteInputParamsOverrides {
                accepted_form: Some(zero_form),
            },
        ))
        .expect("0-byte product decodes");
    let sidecar_prod = HashingByteInputProduct::try_new(sidecar_params).expect("sidecar encodes");
    let sidecar_decoded = sidecar_prod
        .decode_receipt(build_decode_hashing_byte_input_params(
            DecodeHashingByteInputParamsOverrides {
                accepted_form: Some(base_form),
            },
        ))
        .expect("sidecar product decodes");

    // Assert
    assert_eq!(zero_prod.form(), zero_form);
    assert!(zero_decoded.view.payload_bytes.is_empty());
    assert_eq!(sidecar_prod.form(), base_form);
    assert_eq!(sidecar_decoded.view.payload_bytes, vec![0xA1, 0xB2, 0xC3]);
    for (label, bad_params, expected_err) in encode_refusals {
        assert_eq!(
            HashingByteInputProduct::try_new(bad_params),
            Err(expected_err),
            "{label}"
        );
    }
    for (label, accepted_form, bad_prod, expected_err) in decode_refusals {
        assert_eq!(
            bad_prod.decode_receipt(build_decode_hashing_byte_input_params(
                DecodeHashingByteInputParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            )),
            Err(expected_err),
            "{label}"
        );
    }
} // byte_input_product_round_trips_and_refuses_precheck_and_frame_violations

/// Covers: CR-02, BRANCH-SLICE-RANGE-ENCODE-REFUSAL, BRANCH-SLICE-RANGE-ENCODE-SUCCESS, BRANCH-SLICE-RANGE-DECODE-REFUSAL, BRANCH-SLICE-RANGE-DECODE-SUCCESS
/// Contract: HashingSliceRangeProduct round-trips checked 17-byte V1 slice ranges and refuses over-ceiling max_slice_bytes, slice_byte_length overruns, u64 offset overflows, and malformed V1 frames.
/// Arrange: valid boundary slice-range product alongside encode and decode refusal tables.
/// Act: invoke HashingSliceRangeProduct::try_new and decode_receipt across all cases.
/// Assert: valid product round-trips identically and every invalid range or malformed V1 frame returns its exact HashingDeclarationError.
#[test]
fn slice_range_product_enforces_checked_u64_extents_and_17_byte_v1_frames() {
    // Arrange
    let form = build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
        max_slice_bytes: Some(4_096),
    });
    let max_offset_view = build_hashing_slice_range_view(HashingSliceRangeViewOverrides {
        slice_start: Some(u64::MAX - 4_096),
        slice_byte_length: Some(4_096),
    });
    let over_slice_u32 = u32::try_from(MAX_VERIFIED_SLICE_BYTES + 1).expect("bound fits u32");
    let v1 = HashingEncodingVersion::V1.wire_tag();

    let encode_refusals = [
        (
            "max_slice_exceeds_ceiling",
            build_hashing_slice_range_product_constructor_params(
                HashingSliceRangeProductConstructorParamsOverrides {
                    form: Some(build_hashing_slice_range_form(
                        HashingSliceRangeFormOverrides {
                            max_slice_bytes: Some(over_slice_u32),
                        },
                    )),
                    view: None,
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: MAX_VERIFIED_SLICE_BYTES + 1,
            },
        ),
        (
            "slice_len_exceeds_form_max",
            build_hashing_slice_range_product_constructor_params(
                HashingSliceRangeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_slice_range_view(
                        HashingSliceRangeViewOverrides {
                            slice_start: Some(0),
                            slice_byte_length: Some(4_097),
                        },
                    )),
                },
            ),
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes: 4_096,
                actual_bytes: 4_097,
            },
        ),
        (
            "slice_offset_u64_overflow",
            build_hashing_slice_range_product_constructor_params(
                HashingSliceRangeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_slice_range_view(
                        HashingSliceRangeViewOverrides {
                            slice_start: Some(u64::MAX),
                            slice_byte_length: Some(1),
                        },
                    )),
                },
            ),
            HashingDeclarationError::SliceOffsetOverflow {
                slice_start: u64::MAX,
                slice_byte_length: 1,
            },
        ),
    ];

    let mut overflow_frame = vec![v1];
    overflow_frame.extend_from_slice(&4_096_u32.to_le_bytes());
    overflow_frame.extend_from_slice(&u64::MAX.to_le_bytes());
    overflow_frame.extend_from_slice(&1_u32.to_le_bytes());

    // Act
    let prod =
        HashingSliceRangeProduct::try_new(build_hashing_slice_range_product_constructor_params(
            HashingSliceRangeProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(max_offset_view),
            },
        ))
        .expect("valid max-offset slice range encodes");
    let decoded = prod
        .decode_receipt(build_decode_hashing_slice_range_params(
            DecodeHashingSliceRangeParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("valid max-offset slice range decodes");

    // Assert
    assert_eq!(prod.form(), form);
    assert_eq!(decoded.view, max_offset_view);
    for (label, bad_params, expected_err) in encode_refusals {
        assert_eq!(
            HashingSliceRangeProduct::try_new(bad_params),
            Err(expected_err),
            "{label}"
        );
    }
    assert_eq!(
        prod.decode_receipt(build_decode_hashing_slice_range_params(
            DecodeHashingSliceRangeParamsOverrides {
                accepted_form: Some(build_hashing_slice_range_form(
                    HashingSliceRangeFormOverrides {
                        max_slice_bytes: Some(1_024),
                    },
                )),
            },
        )),
        Err(HashingDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        (HashingSliceRangeProduct {
            form,
            canonical_bytes: Vec::new(),
        })
        .decode_receipt(build_decode_hashing_slice_range_params(
            DecodeHashingSliceRangeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(HashingDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        (HashingSliceRangeProduct {
            form,
            canonical_bytes: vec![v1; MAX_HASHING_SLICE_RANGE_ENCODED_BYTES + 1],
        })
        .decode_receipt(build_decode_hashing_slice_range_params(
            DecodeHashingSliceRangeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
            max_encoded_bytes: MAX_HASHING_SLICE_RANGE_ENCODED_BYTES,
            actual_encoded_bytes: MAX_HASHING_SLICE_RANGE_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        (HashingSliceRangeProduct {
            form,
            canonical_bytes: overflow_frame,
        })
        .decode_receipt(build_decode_hashing_slice_range_params(
            DecodeHashingSliceRangeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(HashingDeclarationError::SliceOffsetOverflow {
            slice_start: u64::MAX,
            slice_byte_length: 1,
        })
    );
} // slice_range_product_enforces_checked_u64_extents_and_17_byte_v1_frames
