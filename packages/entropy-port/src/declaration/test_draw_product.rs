//! Unit tests proving [`EntropyDrawProduct`] encoding, form inspection, and receipt decoding across valid and malformed secret frames.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use super::interface::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_ENCODING_VERSION_V1,
    ENTROPY_REQUEST_ENCODING_TAG, EntropyDeclarationError, EntropyDrawFormDescriptor,
    EntropyDrawProduct, MAX_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::mock::{
    EncodeEntropyDrawParamsOverrides, EntropyDrawFormDescriptorOverrides, EntropyDrawViewOverrides,
    build_encode_entropy_draw_params, build_entropy_draw_form_descriptor,
    build_entropy_draw_product, build_entropy_draw_view, wrap_malformed_entropy_draw_product,
};

/// Covers: CR-05, BRANCH-ENCODE-DRAW-ZERO-WIDTH, BRANCH-ENCODE-DRAW-EXCEEDS-MAXIMUM, BRANCH-ENCODE-DRAW-WRONG-MATERIAL-KIND, BRANCH-ENCODE-DRAW-VIEW-WIDTH-MISMATCH
/// Contract: EntropyDrawProduct::encode refuses zero width, width exceeding MAX_ENTROPY_DRAW_BYTE_LENGTH, non-EntropyDraw secret material kinds, and descriptor/view width mismatches.
/// Arrange: table of invalid EncodeEntropyDrawParams covering width 0, width 4097, WrappingKey and PieceGroupKey material kinds, and 32-byte descriptor vs 16-byte view.
/// Act: evaluate EntropyDrawProduct::encode on each invalid parameter set.
/// Assert: each case returns its exact typed EntropyDeclarationError variant.
#[test]
fn draw_product_encode_refuses_out_of_bounds_wrong_material_and_mismatched_widths() {
    // Arrange
    let cases = [
        (
            "BRANCH-ENCODE-DRAW-ZERO-WIDTH",
            build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(0),
                    },
                )),
                ..Default::default()
            }),
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        (
            "BRANCH-ENCODE-DRAW-EXCEEDS-MAXIMUM",
            build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(4097),
                    },
                )),
                ..Default::default()
            }),
            EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: 4097,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-ENCODE-DRAW-WRONG-MATERIAL-KIND:custody-protected",
            build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
                view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                    random_bytes: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 32,
                            }),
                            ..Default::default()
                        },
                    )),
                })),
                ..Default::default()
            }),
            EntropyDeclarationError::UnexpectedSecretMaterialKind {
                actual_kind: SecretMaterialKind::WrappingKey,
            },
        ),
        (
            "BRANCH-ENCODE-DRAW-WRONG-MATERIAL-KIND:memory-only-non-entropy",
            build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
                view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                    random_bytes: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: 32,
                            }),
                            ..Default::default()
                        },
                    )),
                })),
                ..Default::default()
            }),
            EntropyDeclarationError::UnexpectedSecretMaterialKind {
                actual_kind: SecretMaterialKind::PieceGroupKey,
            },
        ),
        (
            "BRANCH-ENCODE-DRAW-VIEW-WIDTH-MISMATCH",
            build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(32),
                    },
                )),
                view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                    random_bytes: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                declared_byte_length: 16,
                            }),
                            ..Default::default()
                        },
                    )),
                })),
            }),
            EntropyDeclarationError::DrawViewWidthMismatch {
                descriptor_byte_length: 32,
                actual_byte_length: 16,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = EntropyDrawProduct::encode(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // draw_product_encode_refuses_out_of_bounds_wrong_material_and_mismatched_widths

/// Covers: CR-05, BRANCH-ENCODE-DRAW-VALID, BRANCH-INSPECT-DRAW-FORM-DESCRIPTOR, BRANCH-DECODE-DRAW-VALID
/// Contract: EntropyDrawProduct::encode frames [0xE1, 1, u32_le, payload] inside SecretFormDescriptor::EntropyDraw, exposes form_descriptor, and decode_receipt recovers a MemoryOnly EntropyDrawView.
/// Arrange: 4-byte EntropyDraw secret payload [0xA1, 0xB2, 0xC3, 0xD4] and independent expected 10-byte framed SecretWrapper.
/// Act: encode EntropyDrawProduct, inspect form_descriptor, decode_receipt, and attempt persistent custody exposure on the decoded view.
/// Assert: encoded product equals the literal 10-byte framed wrapper, form_descriptor matches SecretRandomBytes(4), decoded bytes equal [0xA1, 0xB2, 0xC3, 0xD4], and expose_for_custody is refused as MemoryOnly.
#[test]
fn draw_product_encodes_canonical_secret_frame_and_decodes_memory_only_receipt() {
    // Arrange
    let descriptor = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(4),
    });
    let params = build_encode_entropy_draw_params(EncodeEntropyDrawParamsOverrides {
        form_descriptor: Some(descriptor),
        view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
            random_bytes: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 4,
                    }),
                    secret_bytes: Some(vec![0xA1, 0xB2, 0xC3, 0xD4]),
                },
            )),
        })),
    });
    let expected_wire = wrap_malformed_entropy_draw_product(
        descriptor,
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 10,
            }),
            secret_bytes: Some(vec![
                0xE1_u8, 0x01_u8, 0x04_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0xA1_u8, 0xB2_u8, 0xC3_u8,
                0xD4_u8,
            ]),
        }),
    );

    // Act
    let product = EntropyDrawProduct::encode(params).expect("valid 4-byte draw encode");
    let inspected_form = product.form_descriptor();
    let decoded = product
        .decode_receipt(descriptor)
        .expect("valid 4-byte draw receipt decode");
    let custody_attempt = decoded.random_bytes.expose_for_custody();

    // Assert
    assert_eq!(product, expected_wire);
    assert_eq!(inspected_form, descriptor);
    assert_eq!(
        decoded.random_bytes.expose_secret_bytes(),
        &[0xA1_u8, 0xB2_u8, 0xC3_u8, 0xD4_u8]
    );
    assert_eq!(
        custody_attempt,
        Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EntropyDraw,
        })
    );
} // draw_product_encodes_canonical_secret_frame_and_decodes_memory_only_receipt

/// Covers: CR-05, BRANCH-DECODE-DRAW-ZERO-ACCEPTED-WIDTH, BRANCH-DECODE-DRAW-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM, BRANCH-DECODE-DRAW-FORM-MISMATCH, BRANCH-DECODE-DRAW-WRONG-MATERIAL-KIND, BRANCH-DECODE-DRAW-TRUNCATED-HEADER, BRANCH-DECODE-DRAW-INVALID-TAG, BRANCH-DECODE-DRAW-UNSUPPORTED-VERSION, BRANCH-DECODE-DRAW-ENCODED-WIDTH-MISMATCH, BRANCH-DECODE-DRAW-PAYLOAD-LENGTH-MISMATCH
/// Contract: EntropyDrawProduct::decode_receipt refuses out-of-bounds accepted forms, form mismatches, non-EntropyDraw material kinds, truncated headers, cross-slot or unknown tags, unsupported versions, framed width mismatches, and payload byte length mismatches.
/// Arrange: table of malformed or mismatched draw receipt-decode cases built via builders and wrap_malformed_entropy_draw_product.
/// Act: evaluate product.decode_receipt(accepted_form) across all refusal cases.
/// Assert: every case returns its exact typed EntropyDeclarationError variant.
#[test]
fn draw_product_decode_receipt_refuses_invalid_accepted_forms_and_malformed_secret_frames() {
    // Arrange
    let accepted_4 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(4),
    });
    let actual_8 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(8),
    });
    let valid_4 = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
        form_descriptor: Some(accepted_4),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-DECODE-DRAW-ZERO-ACCEPTED-WIDTH",
            valid_4.clone(),
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 0,
            },
            EntropyDeclarationError::ZeroDrawByteLength,
        ),
        (
            "BRANCH-DECODE-DRAW-ACCEPTED-WIDTH-EXCEEDS-MAXIMUM",
            valid_4,
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: 4097,
            },
            EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: 4097,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-FORM-MISMATCH",
            build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(actual_8),
                ..Default::default()
            }),
            accepted_4,
            EntropyDeclarationError::DrawFormMismatch {
                expected: accepted_4,
                actual: actual_8,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-WRONG-MATERIAL-KIND",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 10,
                    }),
                    secret_bytes: Some(vec![0xE1, 1, 4, 0, 0, 0, 1, 2, 3, 4]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::UnexpectedSecretMaterialKind {
                actual_kind: SecretMaterialKind::WrappingKey,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-TRUNCATED-HEADER",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 5,
                    }),
                    secret_bytes: Some(vec![0xE1, 1, 4, 0, 0]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::TruncatedDrawEncodingHeader {
                actual_byte_length: 5,
                header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-INVALID-TAG:cross-slot-request-tag",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 10,
                    }),
                    secret_bytes: Some(vec![
                        ENTROPY_REQUEST_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        4,
                        0,
                        0,
                        0,
                        1,
                        2,
                        3,
                        4,
                    ]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::InvalidDrawEncodingTag {
                expected_tag: ENTROPY_DRAW_ENCODING_TAG,
                actual_tag: ENTROPY_REQUEST_ENCODING_TAG,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-UNSUPPORTED-VERSION:v2",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 10,
                    }),
                    secret_bytes: Some(vec![
                        ENTROPY_DRAW_ENCODING_TAG,
                        2_u8,
                        4,
                        0,
                        0,
                        0,
                        1,
                        2,
                        3,
                        4,
                    ]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::UnsupportedDrawEncodingVersion {
                actual_version: 2_u8,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-ENCODED-WIDTH-MISMATCH",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 10,
                    }),
                    secret_bytes: Some(vec![
                        ENTROPY_DRAW_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        8,
                        0,
                        0,
                        0,
                        1,
                        2,
                        3,
                        4,
                    ]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::DrawEncodedWidthMismatch {
                expected_byte_length: 4,
                encoded_byte_length: 8,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-PAYLOAD-LENGTH-MISMATCH:short",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 8,
                    }),
                    secret_bytes: Some(vec![
                        ENTROPY_DRAW_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        4,
                        0,
                        0,
                        0,
                        1,
                        2,
                    ]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::InvalidDrawPayloadByteLength {
                expected_total_byte_length: 10,
                actual_total_byte_length: 8,
            },
        ),
        (
            "BRANCH-DECODE-DRAW-PAYLOAD-LENGTH-MISMATCH:long",
            wrap_malformed_entropy_draw_product(
                accepted_4,
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 11,
                    }),
                    secret_bytes: Some(vec![
                        ENTROPY_DRAW_ENCODING_TAG,
                        ENTROPY_ENCODING_VERSION_V1,
                        4,
                        0,
                        0,
                        0,
                        1,
                        2,
                        3,
                        4,
                        5,
                    ]),
                }),
            ),
            accepted_4,
            EntropyDeclarationError::InvalidDrawPayloadByteLength {
                expected_total_byte_length: 10,
                actual_total_byte_length: 11,
            },
        ),
    ];

    for (case_name, product, accepted_form, expected_error) in cases {
        // Act
        let result = product.decode_receipt(accepted_form);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // draw_product_decode_receipt_refuses_invalid_accepted_forms_and_malformed_secret_frames
