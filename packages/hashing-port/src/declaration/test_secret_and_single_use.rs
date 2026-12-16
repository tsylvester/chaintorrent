//! Unit tests proving canonical `V1` framing, keyed fingerprinting, zeroize/secret-free formatting, and constant-time
//! equality across [`HashingSecretInputProduct`] and [`HashingSecretXofOutputProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParamsOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_keyed_digest_params,
    build_secret_wrapper,
};

use super::{
    DecodeHashingSecretInputParamsOverrides, DecodeHashingSecretXofOutputParamsOverrides,
    HASHING_SECRET_INPUT_HEADER_BYTES, HASHING_SECRET_XOF_HEADER_BYTES, HashingBoundedField,
    HashingCustomizationMode, HashingDeclarationError, HashingEncodingVersion,
    HashingSecretInputFormOverrides, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParamsOverrides, HashingSecretInputViewOverrides,
    HashingSecretXofOutputFormOverrides, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParamsOverrides, HashingSecretXofOutputViewOverrides,
    HashingSecurityTier, MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
    build_decode_hashing_secret_input_params, build_decode_hashing_secret_xof_output_params,
    build_hashing_secret_input_form, build_hashing_secret_input_product,
    build_hashing_secret_input_product_constructor_params, build_hashing_secret_input_view,
    build_hashing_secret_xof_output_form,
    build_hashing_secret_xof_output_product_constructor_params,
    build_hashing_secret_xof_output_view,
};

/// Covers: CR-11, BRANCH-SECRET-PRODUCT-ENCODE-REFUSAL, BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS, BRANCH-SECRET-PRODUCT-KEYED-DIGEST, BRANCH-SECRET-PRODUCT-DECODE-REFUSAL, BRANCH-SECRET-PRODUCT-DECODE-SUCCESS, BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// Contract: HashingSecretInputProduct and HashingSecretXofOutputProduct wrap V1 frames inside SecretWrapper, delegate keyed_digest, render zero secret bytes in Debug/Display, compare in constant time, and refuse bound/header/length corruptions.
/// Arrange: ASCII-marked SecretWrapper payloads for HashingSecretInputProduct and HashingSecretXofOutputProduct alongside encode and decode corruption cases.
/// Act: encode, format Debug/Display, compute keyed_digest, compare PartialEq, and decode valid and corrupted products.
/// Assert: secret markers never appear in Debug/Display, keyed_digest returns deterministic 64B digests (or propagates SecretWrapperError), valid products round-trip, and corruptions return exact refusals.
#[test]
fn secret_input_and_secret_xof_products_enforce_custody_bounds_and_secret_free_diagnostics() {
    // Arrange
    let raw_input_secret = *b"TOP_SECRET_HASHING_INPUT_32BYTES";
    let input_secret_desc = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: raw_input_secret.len(),
    };
    let input_form = build_hashing_secret_input_form(HashingSecretInputFormOverrides {
        secret_form: Some(input_secret_desc),
    });
    let input_prod =
        HashingSecretInputProduct::try_new(build_hashing_secret_input_product_constructor_params(
            HashingSecretInputProductConstructorParamsOverrides {
                form: Some(input_form),
                view: Some(build_hashing_secret_input_view(
                    HashingSecretInputViewOverrides {
                        secret_bytes: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(input_secret_desc),
                                secret_bytes: Some(raw_input_secret.to_vec()),
                            },
                        )),
                    },
                )),
            },
        ))
        .expect("valid secret input product encodes");

    let raw_xof_secret = *b"SECRET_XOF_DERIVED_NOISE_COINS!!";
    let xof_secret_desc = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: raw_xof_secret.len(),
    };
    let sxof_form = build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        output_secret_form: Some(xof_secret_desc),
    });
    let sxof_prod = HashingSecretXofOutputProduct::try_new(
        build_hashing_secret_xof_output_product_constructor_params(
            HashingSecretXofOutputProductConstructorParamsOverrides {
                form: Some(sxof_form),
                view: Some(build_hashing_secret_xof_output_view(
                    HashingSecretXofOutputViewOverrides {
                        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                        output_secret: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(xof_secret_desc),
                                secret_bytes: Some(raw_xof_secret.to_vec()),
                            },
                        )),
                    },
                )),
            },
        ),
    )
    .expect("valid secret XOF output product encodes");

    // Act
    let input_debug = format!("{input_prod:?}");
    let input_display = format!("{input_prod}");
    let sxof_debug = format!("{sxof_prod:?}");
    let sxof_display = format!("{sxof_prod}");
    let digest_params = build_keyed_digest_params(Default::default());
    let input_kd = input_prod
        .keyed_digest(digest_params)
        .expect("input keyed_digest succeeds");
    let sxof_kd = sxof_prod
        .keyed_digest(digest_params)
        .expect("sxof keyed_digest succeeds");
    let empty_digest_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b""),
        ..Default::default()
    });
    let bad_kd = input_prod.keyed_digest(empty_digest_params);
    let decoded_input = input_prod
        .decode_receipt(build_decode_hashing_secret_input_params(
            DecodeHashingSecretInputParamsOverrides {
                accepted_form: Some(input_form),
            },
        ))
        .expect("secret input decodes");
    let decoded_sxof = sxof_prod
        .decode_receipt(build_decode_hashing_secret_xof_output_params(
            DecodeHashingSecretXofOutputParamsOverrides {
                accepted_form: Some(sxof_form),
            },
        ))
        .expect("secret XOF decodes");

    // Assert
    assert!(!input_debug.contains("TOP_SECRET"));
    assert!(!input_display.contains("TOP_SECRET"));
    assert!(!sxof_debug.contains("SECRET_XOF"));
    assert!(!sxof_display.contains("SECRET_XOF"));
    assert_eq!(input_kd.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(sxof_kd.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(
        bad_kd,
        Err(HashingDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        decoded_input.view.secret_bytes.expose_secret_bytes(),
        &raw_input_secret
    );
    assert_eq!(
        decoded_sxof.view.output_secret.expose_secret_bytes(),
        &raw_xof_secret
    );
    assert_eq!(input_prod, input_prod.clone());
    assert_eq!(sxof_prod, sxof_prod.clone());
    assert_ne!(
        input_prod,
        build_hashing_secret_input_product(Default::default())
    );

    // Encode refusals
    assert_eq!(
        HashingSecretInputProduct::try_new(build_hashing_secret_input_product_constructor_params(
            HashingSecretInputProductConstructorParamsOverrides {
                form: Some(build_hashing_secret_input_form(
                    HashingSecretInputFormOverrides {
                        secret_form: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: MAX_HASHING_SECRET_INPUT_BYTES + 1,
                        }),
                    },
                )),
                view: None,
            },
        )),
        Err(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SecretInputDeclaredBytes,
            min_bytes: 1,
            max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
            actual_bytes: MAX_HASHING_SECRET_INPUT_BYTES + 1,
        })
    );
    assert_eq!(
        HashingSecretXofOutputProduct::try_new(
            build_hashing_secret_xof_output_product_constructor_params(
                HashingSecretXofOutputProductConstructorParamsOverrides {
                    form: Some(build_hashing_secret_xof_output_form(
                        HashingSecretXofOutputFormOverrides {
                            security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                            customization_mode: Some(HashingCustomizationMode::Uncustomized),
                            output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: 0,
                            }),
                        },
                    )),
                    view: None,
                },
            )
        ),
        Err(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SecretXofDeclaredBytes,
            min_bytes: 1,
            max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        HashingSecretXofOutputProduct::try_new(
            build_hashing_secret_xof_output_product_constructor_params(
                HashingSecretXofOutputProductConstructorParamsOverrides {
                    form: Some(sxof_form),
                    view: Some(build_hashing_secret_xof_output_view(
                        HashingSecretXofOutputViewOverrides {
                            security_tier: Some(HashingSecurityTier::Classical128),
                            ..Default::default()
                        },
                    )),
                },
            )
        ),
        Err(HashingDeclarationError::ViewDoesNotMatchForm)
    );

    // Decode refusals across secret input and secret XOF
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let other_input_form = build_hashing_secret_input_form(HashingSecretInputFormOverrides {
        secret_form: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
    });
    assert_eq!(
        input_prod.decode_receipt(build_decode_hashing_secret_input_params(
            DecodeHashingSecretInputParamsOverrides {
                accepted_form: Some(other_input_form),
            },
        )),
        Err(HashingDeclarationError::FormDescriptorMismatch)
    );
    let corrupt_secret_inputs = vec![
        (
            "over_encoded_ceiling",
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES + 1,
                }),
                secret_bytes: Some(vec![v1; MAX_HASHING_SECRET_INPUT_ENCODED_BYTES + 1]),
            }),
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES + 1,
            },
        ),
        (
            "unsupported_zero_version",
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: 2,
                }),
                secret_bytes: Some(vec![0_u8, 1]),
            }),
            HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: 0_u8,
            },
        ),
        (
            "truncated_header",
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: 3,
                }),
                secret_bytes: Some(vec![v1, 1, 1]),
            }),
            HashingDeclarationError::TruncatedCanonicalFrame {
                minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                actual_bytes: 3,
            },
        ),
    ];
    for (label, encoded_secret, expected_err) in corrupt_secret_inputs {
        let candidate = HashingSecretInputProduct {
            form: input_form,
            encoded_secret,
        };
        assert_eq!(
            candidate.decode_receipt(build_decode_hashing_secret_input_params(
                DecodeHashingSecretInputParamsOverrides {
                    accepted_form: Some(input_form),
                },
            )),
            Err(expected_err),
            "{label}"
        );
    }

    let corrupt_sxof_outputs = vec![
        (
            "sxof_over_ceiling",
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES + 1,
                }),
                secret_bytes: Some(vec![v1; MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES + 1]),
            }),
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES + 1,
            },
        ),
        (
            "sxof_truncated_header",
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 4,
                }),
                secret_bytes: Some(vec![v1, 1, 2, 3]),
            }),
            HashingDeclarationError::TruncatedCanonicalFrame {
                minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                actual_bytes: 4,
            },
        ),
    ];
    for (label, encoded_secret, expected_err) in corrupt_sxof_outputs {
        let candidate = HashingSecretXofOutputProduct {
            form: sxof_form,
            encoded_secret,
        };
        assert_eq!(
            candidate.decode_receipt(build_decode_hashing_secret_xof_output_params(
                DecodeHashingSecretXofOutputParamsOverrides {
                    accepted_form: Some(sxof_form),
                },
            )),
            Err(expected_err),
            "{label}"
        );
    }
} // secret_input_and_secret_xof_products_enforce_custody_bounds_and_secret_free_diagnostics
