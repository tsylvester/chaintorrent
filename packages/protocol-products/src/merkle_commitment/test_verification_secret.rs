//! Unit tests for [`MerkleVerificationSecretProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParamsOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_keyed_digest_params, build_secret_wrapper,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::codec_framing::{encode_canonical_frame, secret_frame_schema};
use super::{
    CommitmentSchemeId, DecodeMerkleVerificationSecretParamsOverrides, MerkleCodecKind,
    MerkleCommitmentError, MerkleVerificationSecretForm, MerkleVerificationSecretFormOverrides,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, VERIFICATION_SECRET_BYTE_LENGTH,
    build_decode_merkle_verification_secret_params, build_merkle_verification_secret_form,
    build_merkle_verification_secret_product,
    build_merkle_verification_secret_product_constructor_params,
    build_merkle_verification_secret_view,
};

/// Covers: SW-04@v3, EC-02@v3, BRANCH-SECRET-PRODUCT-ENCODE-MISMATCH-OR-INVALID-DESCRIPTOR, BRANCH-SECRET-PRODUCT-ENCODE-ALL-ZERO-REFUSED
/// Contract: MerkleVerificationSecretProduct::try_new refuses scheme mismatch, wrong SecretFormDescriptor, and all-zero 32-byte keys.
/// Arrange: mismatched scheme view, PieceGroupKey SecretWrapper, 16-byte VerificationSecret wrapper, and all-zero 32-byte VerificationSecret wrapper.
/// Act: invoke MerkleVerificationSecretProduct::try_new on each invalid input.
/// Assert: exact errors match ViewDoesNotMatchForm, InvalidVerificationSecretDescriptor, and AllZeroVerificationSecret.
#[test]
fn merkle_verification_secret_product_try_new_refuses_mismatched_descriptor_and_zero_keys() {
    // Arrange
    let form = build_merkle_verification_secret_form(MerkleVerificationSecretFormOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        codec_kind: Some(MerkleCodecKind::FieldFrame),
    });
    let bad_scheme = build_merkle_verification_secret_product_constructor_params(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: Some(build_merkle_verification_secret_view(
                MerkleVerificationSecretViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    verification_secret: None,
                },
            )),
        },
    );
    let piece_desc = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
    };
    let bad_kind = build_merkle_verification_secret_product_constructor_params(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: Some(build_merkle_verification_secret_view(
                MerkleVerificationSecretViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    verification_secret: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(piece_desc),
                            secret_bytes: Some(vec![0x11_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
                        },
                    )),
                },
            )),
        },
    );
    let short_desc = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let bad_len = build_merkle_verification_secret_product_constructor_params(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: Some(build_merkle_verification_secret_view(
                MerkleVerificationSecretViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    verification_secret: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(short_desc),
                            secret_bytes: Some(vec![0x22_u8; 16]),
                        },
                    )),
                },
            )),
        },
    );
    let zero_key = build_merkle_verification_secret_product_constructor_params(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: Some(build_merkle_verification_secret_view(
                MerkleVerificationSecretViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    verification_secret: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                            }),
                            secret_bytes: Some(vec![0_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
                        },
                    )),
                },
            )),
        },
    );

    // Act
    let r_scheme = MerkleVerificationSecretProduct::try_new(bad_scheme);
    let r_kind = MerkleVerificationSecretProduct::try_new(bad_kind);
    let r_len = MerkleVerificationSecretProduct::try_new(bad_len);
    let r_zero = MerkleVerificationSecretProduct::try_new(zero_key);

    // Assert
    assert_eq!(r_scheme, Err(MerkleCommitmentError::ViewDoesNotMatchForm));
    assert_eq!(
        r_kind,
        Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
            expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            actual_descriptor: piece_desc,
        })
    );
    assert_eq!(
        r_len,
        Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
            expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            actual_descriptor: short_desc,
        })
    );
    assert_eq!(
        r_zero,
        Err(MerkleCommitmentError::AllZeroVerificationSecret)
    );
} // merkle_verification_secret_product_try_new_refuses_mismatched_descriptor_and_zero_keys

/// Covers: SW-04@v3, EC-02@v3, XA-01@v4, BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-SECRET-PRODUCT-KEYED-DIGEST, BRANCH-SECRET-PRODUCT-DECODE-SUCCESS@v2, BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// Contract: MerkleVerificationSecretProduct round-trips all 4 closed forms, computes keyed_digest, formats without secret leakage, and implements constant-time PartialEq.
/// Arrange: ASCII secret payload wrapped in VerificationSecret across all 4 MerkleVerificationSecretForm::ALL variants (plus alternate-key and opposite-codec-form products) and empty-key digest params.
/// Act: encode, format Debug/Display, evaluate keyed_digest (valid and empty key), decode_receipt, and compare via PartialEq.
/// Assert: round-trip views compare equal, Debug/Display omit secret text, keyed_digest succeeds and maps SecretWrapperError, and PartialEq distinguishes form and key.
#[test]
fn merkle_verification_secret_product_round_trips_digests_renders_safely_and_compares_ct() {
    // Arrange
    let secret_ascii = *b"ULTRA_SECRET_KEY_32_BYTES_DO_NOT";
    let alt_ascii = *b"OTHER_SECRET_KEY_32_BYTES_DO_NOT";
    let valid_digest_params = build_keyed_digest_params(KeyedDigestParamsOverrides::default());
    let empty_digest_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b""),
        ..Default::default()
    });

    // Act & Assert
    for form in MerkleVerificationSecretForm::ALL {
        // Arrange
        let view = build_merkle_verification_secret_view(MerkleVerificationSecretViewOverrides {
            scheme_id: Some(form.scheme_id),
            verification_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                    }),
                    secret_bytes: Some(secret_ascii.to_vec()),
                },
            )),
        });
        let other_form =
            build_merkle_verification_secret_form(MerkleVerificationSecretFormOverrides {
                scheme_id: Some(form.scheme_id),
                codec_kind: Some(match form.codec_kind {
                    MerkleCodecKind::FieldFrame => MerkleCodecKind::EvmAbi,
                    MerkleCodecKind::EvmAbi => MerkleCodecKind::FieldFrame,
                }),
            });
        let other_form_product = build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                form: Some(other_form),
                view: Some(view.clone()),
            },
        );
        let alt_product = build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(build_merkle_verification_secret_view(
                    MerkleVerificationSecretViewOverrides {
                        scheme_id: Some(form.scheme_id),
                        verification_secret: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                                }),
                                secret_bytes: Some(alt_ascii.to_vec()),
                            },
                        )),
                    },
                )),
            },
        );

        // Act
        let product = MerkleVerificationSecretProduct::try_new(
            build_merkle_verification_secret_product_constructor_params(
                MerkleVerificationSecretProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(view.clone()),
                },
            ),
        )
        .expect("valid secret product encodes");
        let cloned = product.clone();
        let debug_str = format!("{product:?}");
        let display_str = format!("{product}");
        let digest_ok = product.keyed_digest(valid_digest_params);
        let digest_err = product.keyed_digest(empty_digest_params);
        let decoded = product
            .decode_receipt(build_decode_merkle_verification_secret_params(
                DecodeMerkleVerificationSecretParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid secret product decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(product, cloned);
        assert_ne!(product, other_form_product);
        assert_ne!(product, alt_product);
        assert_eq!(decoded.view, view);
        assert!(!debug_str.contains("ULTRA_SECRET_KEY"));
        assert!(!display_str.contains("ULTRA_SECRET_KEY"));
        assert!(digest_ok.is_ok());
        assert_eq!(
            digest_err,
            Err(MerkleCommitmentError::SecretWrapper(
                SecretWrapperError::EmptyDigestKey
            ))
        );
    }
} // merkle_verification_secret_product_round_trips_digests_renders_safely_and_compares_ct

/// Covers: SW-04@v3, XA-01@v4, BRANCH-SECRET-PRODUCT-DECODE-UNSUPPORTED-VERSION@v2, BRANCH-SECRET-PRODUCT-DECODE-REFUSAL@v2
/// Contract: MerkleVerificationSecretProduct::decode_receipt refuses mismatched forms, wrong inner SecretMaterialKind, unsupported version tags (including 0 and V2=2), corrupt V1 frames, wrong scheme tag, and zero keys.
/// Arrange: valid secret product decoded under wrong form, PieceGroupKey inner wrapper, unsupported-version wrappers (wire tags 0 and 2), V1-prefixed truncated frame wrapper, wrong scheme_tag frame, and zero-key frame.
/// Act: invoke decode_receipt on all seven refusal wrappers.
/// Assert: exact errors match FormDescriptorMismatch, InvalidVerificationSecretDescriptor, UnsupportedEncodingVersion (0 and 2), CanonicalCodec, EncodedHeaderTagMismatch, and AllZeroVerificationSecret.
#[test]
fn merkle_verification_secret_product_decode_receipt_refuses_corrupt_wrappers() {
    // Arrange
    let form = MerkleVerificationSecretForm::ALL[0];
    let other_form = MerkleVerificationSecretForm::ALL[1];
    let valid = build_merkle_verification_secret_product(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let piece_desc = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
    };
    let wrong_material = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(piece_desc),
            secret_bytes: Some(vec![0x55_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
        }),
    };
    let bad_version = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 2,
            }),
            secret_bytes: Some(vec![0_u8, 0xAA_u8]),
        }),
    };
    let bad_v2_version = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 2,
            }),
            secret_bytes: Some(vec![2_u8, 0xAA_u8]),
        }),
    };
    let truncated = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 2,
            }),
            secret_bytes: Some(vec![1_u8, 0x00_u8]),
        }),
    };
    let encode_secret_frame = |scheme_code: u8, key: [u8; VERIFICATION_SECRET_BYTE_LENGTH]| {
        let bytes = encode_canonical_frame(
            MerkleCodecKind::FieldFrame,
            secret_frame_schema().expect("secret schema valid"),
            vec![FieldValue::Uint8(scheme_code), FieldValue::Bytes32(key)],
        )
        .expect("secret frame encodes");
        MerkleVerificationSecretProduct {
            form,
            encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: bytes.len(),
                }),
                secret_bytes: Some(bytes),
            }),
        }
    };
    let wrong_tag = encode_secret_frame(2_u8, [0x44_u8; VERIFICATION_SECRET_BYTE_LENGTH]);
    let zero_key = encode_secret_frame(1_u8, [0_u8; VERIFICATION_SECRET_BYTE_LENGTH]);
    let params = build_decode_merkle_verification_secret_params(
        DecodeMerkleVerificationSecretParamsOverrides {
            accepted_form: Some(form),
        },
    );

    // Act
    let r_form = valid.decode_receipt(build_decode_merkle_verification_secret_params(
        DecodeMerkleVerificationSecretParamsOverrides {
            accepted_form: Some(other_form),
        },
    ));
    let r_mat = wrong_material.decode_receipt(params);
    let r_ver = bad_version.decode_receipt(params);
    let r_v2_ver = bad_v2_version.decode_receipt(params);
    let r_trunc = truncated.decode_receipt(params);
    let r_tag = wrong_tag.decode_receipt(params);
    let r_zero = zero_key.decode_receipt(params);

    // Assert
    assert_eq!(r_form, Err(MerkleCommitmentError::FormDescriptorMismatch));
    assert_eq!(
        r_mat,
        Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
            expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            actual_descriptor: piece_desc,
        })
    );
    assert_eq!(
        r_ver,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 0_u8,
        })
    );
    assert_eq!(
        r_v2_ver,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2_u8,
        })
    );
    assert_eq!(
        r_trunc,
        Err(MerkleCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
    assert_eq!(r_tag, Err(MerkleCommitmentError::EncodedHeaderTagMismatch));
    assert_eq!(
        r_zero,
        Err(MerkleCommitmentError::AllZeroVerificationSecret)
    );
} // merkle_verification_secret_product_decode_receipt_refuses_corrupt_wrappers
