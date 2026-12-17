//! Unit tests for [`MerkleRootProduct`] and [`MerkleVerificationSecretProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParamsOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_keyed_digest_params, build_secret_wrapper,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::codec_framing::{encode_canonical_frame, root_frame_schema, secret_frame_schema};
use super::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides,
    DecodeMerkleVerificationSecretParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleCommitmentError, MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    MerkleVerificationSecretFormOverrides, MerkleVerificationSecretProduct,
    MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, VERIFICATION_SECRET_BYTE_LENGTH,
    build_decode_merkle_root_params, build_decode_merkle_verification_secret_params,
    build_merkle_root, build_merkle_root_product, build_merkle_root_product_constructor_params,
    build_merkle_verification_secret_form, build_merkle_verification_secret_product,
    build_merkle_verification_secret_product_constructor_params,
    build_merkle_verification_secret_view,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-ROOT-PRODUCT-ENCODE-VIEW-MISMATCH
/// Contract: MerkleRootProduct::try_new refuses Option C1 non-CtMerkle512_4kV1 Public roots and mismatched (form, view) pairs.
/// Arrange: Blake3Bao1k root paired with PlaintextPublic, Blake3Bao1k root paired with ClaimSet, and PlaintextAbsent view paired with Ciphertext form.
/// Act: invoke MerkleRootProduct::try_new on each mismatched parameter set.
/// Assert: PlaintextPublic returns PublicPlaintextRequiresCtMerkle512 and ClaimSet/variant mismatches return ViewDoesNotMatchForm.
#[test]
fn merkle_root_product_try_new_refuses_option_c1_and_form_view_mismatches() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let pub_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleRootView::PlaintextPublic { root: bao_root }),
        });
    let claim_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            view: Some(MerkleRootView::ClaimSet { root: bao_root }),
        });
    let variant_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleRootView::PlaintextAbsent),
        });

    // Act
    let pub_res = MerkleRootProduct::try_new(pub_bad);
    let claim_res = MerkleRootProduct::try_new(claim_bad);
    let variant_res = MerkleRootProduct::try_new(variant_bad);

    // Assert
    assert_eq!(
        pub_res,
        Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(claim_res, Err(MerkleCommitmentError::ViewDoesNotMatchForm));
    assert_eq!(
        variant_res,
        Err(MerkleCommitmentError::ViewDoesNotMatchForm)
    );
} // merkle_root_product_try_new_refuses_option_c1_and_form_view_mismatches

/// Covers: CR-02@v3, EC-02@v2, XA-01@v3, BRANCH-ROOT-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-ROOT-PRODUCT-DECODE-SUCCESS@v2, BRANCH-ROOT-PRODUCT-DECODE-FORM-MISMATCH, BRANCH-ROOT-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-ROOT-PRODUCT-DECODE-UNSUPPORTED-VERSION, BRANCH-ROOT-PRODUCT-DECODE-CODEC-ERROR@v2
/// Contract: MerkleRootProduct round-trips all 18 closed forms across FieldFrame and EvmAbi and refuses mismatched forms, empty encodings, unsupported version tags, and truncated V1 wire bytes.
/// Arrange: valid built MerkleRootProduct for every variant in MerkleRootForm::ALL plus empty, unsupported-version (wire tag 2), and V1-prefixed truncated wrappers.
/// Act: decode each valid wrapper against its form, decode against a distinct form, and decode empty, unsupported-version, and truncated wrappers.
/// Assert: every valid wrapper round-trips its form and view, form mismatch returns FormDescriptorMismatch, empty returns EmptyCanonicalEncoding, bad version returns UnsupportedEncodingVersion, and truncated V1 wire returns CanonicalCodec.
#[test]
fn merkle_root_product_round_trips_all_forms_and_refuses_form_and_codec_errors() {
    // Arrange
    let forms = MerkleRootForm::ALL;
    let first_form = forms[0];
    let second_form = forms[1];
    let empty_wrapper = MerkleRootProduct {
        form: first_form,
        canonical_bytes: Vec::new(),
    };
    let bad_version = MerkleRootProduct {
        form: first_form,
        canonical_bytes: vec![2_u8, 0xAA_u8],
    };
    let truncated = MerkleRootProduct {
        form: first_form,
        canonical_bytes: vec![1_u8, 0x00_u8],
    };

    // Act & Assert
    for form in forms {
        // Arrange
        let params = build_merkle_root_product_constructor_params(
            MerkleRootProductConstructorParamsOverrides {
                form: Some(form),
                view: None,
            },
        );

        // Act
        let product = MerkleRootProduct::try_new(params).expect("valid root form encodes");
        let decoded = product
            .decode_receipt(build_decode_merkle_root_params(
                DecodeMerkleRootParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid root product decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let mismatch = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(first_form),
        view: None,
    })
    .decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(second_form),
        },
    ));
    let empty_err = empty_wrapper.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));
    let ver_err = bad_version.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));
    let codec_err = truncated.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));

    // Assert
    assert_eq!(mismatch, Err(MerkleCommitmentError::FormDescriptorMismatch));
    assert_eq!(
        empty_err,
        Err(MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2_u8,
        })
    );
    assert_eq!(
        codec_err,
        Err(MerkleCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
} // merkle_root_product_round_trips_all_forms_and_refuses_form_and_codec_errors

/// Covers: CR-02@v3, EC-02@v2, XA-01@v3, BRANCH-ROOT-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL@v2
/// Contract: MerkleRootProduct::decode_receipt refuses mismatched wire header tags, non-zero PlaintextAbsent roots, and all-zero or dirty-padded roots.
/// Arrange: 4-field FieldFrame wrappers carrying altered role tag, non-zero PlaintextAbsent root, all-zero CtMerkle512 root, and dirty-padded Blake3Bao1k root.
/// Act: invoke decode_receipt on each domain-corrupted MerkleRootProduct.
/// Assert: exact refusals match EncodedHeaderTagMismatch, AbsentPlaintextCarriesNonZeroRoot, AllZeroMerkleRoot, and NonCanonicalBlake3RootPadding.
#[test]
fn merkle_root_product_decode_receipt_refuses_domain_corrupted_frames() {
    // Arrange
    let encode = |r: u8, s: u8, d: u8, root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH]| {
        encode_canonical_frame(
            MerkleCodecKind::FieldFrame,
            root_frame_schema().expect("root schema valid"),
            vec![
                FieldValue::Uint8(r),
                FieldValue::Uint8(s),
                FieldValue::Uint8(d),
                FieldValue::Bytes64(root_bytes),
            ],
        )
        .expect("4-field frame encodes")
    };
    let pub_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let absent_form = MerkleRootForm::PlaintextAbsent {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_tag = MerkleRootProduct {
        form: pub_form,
        canonical_bytes: encode(2_u8, 1_u8, 1_u8, [0x44_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let absent_nonzero = MerkleRootProduct {
        form: absent_form,
        canonical_bytes: encode(1_u8, 0_u8, 3_u8, [0x01_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let zero_root = MerkleRootProduct {
        form: pub_form,
        canonical_bytes: encode(1_u8, 1_u8, 1_u8, [0_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let dirty_bao = MerkleRootProduct {
        form: bao_form,
        canonical_bytes: encode(2_u8, 2_u8, 0_u8, [0x99_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };

    // Act
    let r_tag = bad_tag.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(pub_form),
        },
    ));
    let r_absent = absent_nonzero.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(absent_form),
        },
    ));
    let r_zero = zero_root.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(pub_form),
        },
    ));
    let r_bao = dirty_bao.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(bao_form),
        },
    ));

    // Assert
    assert_eq!(r_tag, Err(MerkleCommitmentError::EncodedHeaderTagMismatch));
    assert_eq!(
        r_absent,
        Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot)
    );
    assert_eq!(
        r_zero,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert_eq!(
        r_bao,
        Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
} // merkle_root_product_decode_receipt_refuses_domain_corrupted_frames

/// Covers: SW-04@v2, EC-02@v2, BRANCH-SECRET-PRODUCT-ENCODE-MISMATCH-OR-INVALID-DESCRIPTOR, BRANCH-SECRET-PRODUCT-ENCODE-ALL-ZERO-REFUSED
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

/// Covers: SW-04@v2, EC-02@v2, XA-01@v3, BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-SECRET-PRODUCT-KEYED-DIGEST, BRANCH-SECRET-PRODUCT-DECODE-SUCCESS@v2, BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ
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
    for form in super::MerkleVerificationSecretForm::ALL {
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

/// Covers: SW-04@v2, XA-01@v3, BRANCH-SECRET-PRODUCT-DECODE-UNSUPPORTED-VERSION, BRANCH-SECRET-PRODUCT-DECODE-REFUSAL@v2
/// Contract: MerkleVerificationSecretProduct::decode_receipt refuses mismatched forms, wrong inner SecretMaterialKind, unsupported version tags, corrupt V1 frames, wrong scheme tag, and zero keys.
/// Arrange: valid secret product decoded under wrong form, PieceGroupKey inner wrapper, unsupported-version wrapper, V1-prefixed truncated frame wrapper, wrong scheme_tag frame, and zero-key frame.
/// Act: invoke decode_receipt on all six refusal wrappers.
/// Assert: exact errors match FormDescriptorMismatch, InvalidVerificationSecretDescriptor, UnsupportedEncodingVersion, CanonicalCodec, EncodedHeaderTagMismatch, and AllZeroVerificationSecret.
#[test]
fn merkle_verification_secret_product_decode_receipt_refuses_corrupt_wrappers() {
    // Arrange
    let form = super::MerkleVerificationSecretForm::ALL[0];
    let other_form = super::MerkleVerificationSecretForm::ALL[1];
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
