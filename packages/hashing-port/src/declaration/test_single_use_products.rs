//! Unit tests proving canonical `V1` header framing, borrow-only receipt decoding, keyed fingerprinting,
//! secret-free diagnostics, constant-time equality, output-emission commit, and unconsumed move recovery on
//! [`HashingSingleUseInputProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParamsOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_keyed_digest_params,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_commit_params, build_single_use_wrapper,
};
use subtle::ConstantTimeEq;

use super::{
    DecodeHashingSingleUseInputParamsOverrides, HASHING_SINGLE_USE_HEADER_BYTES,
    HashingBoundedField, HashingDeclarationError, HashingEncodingVersion,
    HashingSingleUseInputFormOverrides, HashingSingleUseInputProduct,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputViewOverrides,
    MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    build_decode_hashing_single_use_input_params, build_hashing_single_use_encode_error,
    build_hashing_single_use_input_form, build_hashing_single_use_input_product,
    build_hashing_single_use_input_product_constructor_params, build_hashing_single_use_input_view,
};

/// Covers: CR-11, BRANCH-SINGLE-USE-INPUT-ENCODE-REFUSAL-RECOVERED, BRANCH-SINGLE-USE-INPUT-ENCODE-SUCCESS, BRANCH-SINGLE-USE-INPUT-DECODE-REFUSAL-UNCONSUMED, BRANCH-SINGLE-USE-INPUT-DECODE-BORROW-SUCCESS, BRANCH-SINGLE-USE-INPUT-KEYED-DIGEST, BRANCH-SINGLE-USE-INPUT-COMMIT-AND-MOVE-RECOVERY, BRANCH-SINGLE-USE-INPUT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// Contract: HashingSingleUseInputProduct preserves move-only SingleUseWrapper custody across encode refusals, borrow-only decode_receipt, keyed_digest, Debug/Display, constant-time equality, OutputEmission commit, and unconsumed move recovery.
/// Arrange: secret-backed and PublicUnscoped SingleUseWrapper payloads with ASCII markers alongside encode-refusal and decode-refusal header/wrapper corruptions.
/// Act: encode, format Debug/Display, compute keyed_digest, compare ct_eq/PartialEq, borrow via decode_receipt, recover unconsumed wrappers on encode/decode refusal, and commit valid product on OutputEmission.
/// Assert: zero raw bytes appear in Debug/Display, encode and decode refusals preserve unconsumed SingleUseWrapper custody for later commit, borrow decode leaves custody intact, and OutputEmission commit succeeds once.
#[test]
fn single_use_input_product_preserves_unconsumed_custody_and_secret_free_diagnostics() {
    // Arrange
    let raw_marker = *b"SINGLE_USE_PREIMAGE_16B!";
    let secret_desc = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: raw_marker.len(),
    };
    let su_desc = SingleUseFormDescriptor::Unscoped {
        secret_form: secret_desc,
    };
    let su_form = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(su_desc),
    });
    let valid_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_desc),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_desc),
                secret_bytes: Some(raw_marker.to_vec()),
            },
        ))),
    });
    let twin_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_desc),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_desc),
                secret_bytes: Some(raw_marker.to_vec()),
            },
        ))),
    });
    let twin_expected = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_desc),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_desc),
                secret_bytes: Some(raw_marker.to_vec()),
            },
        ))),
    });
    let err_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_desc),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_desc),
                secret_bytes: Some(raw_marker.to_vec()),
            },
        ))),
    });
    let err_expected = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_desc),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_desc),
                secret_bytes: Some(raw_marker.to_vec()),
            },
        ))),
    });
    let pub_marker = *b"PUBLIC_SU_MARKER";
    let pub_su_desc = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: pub_marker.len(),
    };
    let pub_su_form = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(pub_su_desc),
    });
    let pub_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(pub_su_desc),
        material: Some(SingleUseMaterial::Public(pub_marker.to_vec())),
    });

    // Act
    let valid_prod = HashingSingleUseInputProduct::try_new(
        build_hashing_single_use_input_product_constructor_params(
            HashingSingleUseInputProductConstructorParamsOverrides {
                form: Some(su_form),
                view: Some(build_hashing_single_use_input_view(
                    HashingSingleUseInputViewOverrides {
                        single_use_input: Some(valid_wrapper),
                    },
                )),
            },
        ),
    )
    .expect("valid single-use input encodes");
    let twin_prod = HashingSingleUseInputProduct::try_new(
        build_hashing_single_use_input_product_constructor_params(
            HashingSingleUseInputProductConstructorParamsOverrides {
                form: Some(su_form),
                view: Some(build_hashing_single_use_input_view(
                    HashingSingleUseInputViewOverrides {
                        single_use_input: Some(twin_wrapper),
                    },
                )),
            },
        ),
    )
    .expect("twin single-use input encodes");

    let prod_debug = format!("{valid_prod:?}");
    let prod_display = format!("{valid_prod}");
    let ct_same = bool::from(valid_prod.ct_eq(&twin_prod));
    let kd = valid_prod
        .keyed_digest(build_keyed_digest_params(Default::default()))
        .expect("single-use keyed_digest succeeds");
    let empty_digest_params = build_keyed_digest_params(KeyedDigestParamsOverrides {
        digest_key: Some(b""),
        ..Default::default()
    });
    let bad_kd = valid_prod.keyed_digest(empty_digest_params);
    let borrowed = valid_prod
        .decode_receipt(build_decode_hashing_single_use_input_params(
            DecodeHashingSingleUseInputParamsOverrides {
                accepted_form: Some(su_form),
            },
        ))
        .expect("borrow-only decode_receipt succeeds");
    assert_eq!(borrowed.view.single_use_form, su_desc);
    let commit_receipt = valid_prod
        .commit_for_output_emission()
        .expect("commit_for_output_emission consumes wrapper once");
    let recovered_from_twin = twin_prod.into_unconsumed_single_use_wrapper();
    let pub_prod = HashingSingleUseInputProduct::try_new(
        build_hashing_single_use_input_product_constructor_params(
            HashingSingleUseInputProductConstructorParamsOverrides {
                form: Some(pub_su_form),
                view: Some(build_hashing_single_use_input_view(
                    HashingSingleUseInputViewOverrides {
                        single_use_input: Some(pub_wrapper),
                    },
                )),
            },
        ),
    )
    .expect("valid PublicUnscoped single-use input encodes");
    let pub_debug = format!("{pub_prod:?}");
    let pub_display = format!("{pub_prod}");
    let pub_borrowed = pub_prod
        .decode_receipt(build_decode_hashing_single_use_input_params(
            DecodeHashingSingleUseInputParamsOverrides {
                accepted_form: Some(pub_su_form),
            },
        ))
        .expect("PublicUnscoped borrow-only decode_receipt succeeds");
    assert_eq!(pub_borrowed.view.single_use_form, pub_su_desc);
    let pub_su_receipt = pub_prod
        .commit_for_output_emission()
        .expect("PublicUnscoped commit_for_output_emission consumes wrapper once");

    // Assert
    assert!(!prod_debug.contains("SINGLE_USE_PREIMAGE"));
    assert!(!prod_display.contains("SINGLE_USE_PREIMAGE"));
    assert!(!pub_debug.contains("PUBLIC_SU_MARKER"));
    assert!(!pub_display.contains("PUBLIC_SU_MARKER"));
    assert!(ct_same);
    assert_eq!(kd.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(
        bad_kd,
        Err(HashingDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        pub_su_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(recovered_from_twin, twin_expected);

    // Encode refusal recovery (out-of-range bound + mismatched descriptor)
    let over_su_form = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1,
        }),
    });
    let encode_err = HashingSingleUseInputProduct::try_new(
        build_hashing_single_use_input_product_constructor_params(
            HashingSingleUseInputProductConstructorParamsOverrides {
                form: Some(over_su_form),
                view: Some(build_hashing_single_use_input_view(
                    HashingSingleUseInputViewOverrides {
                        single_use_input: Some(err_wrapper),
                    },
                )),
            },
        ),
    )
    .expect_err("over-bound single-use form must fail try_new");
    let err_debug = format!("{encode_err:?}");
    let err_display = format!("{encode_err}");
    assert!(!err_debug.contains("SINGLE_USE_PREIMAGE"));
    assert!(!err_display.contains("SINGLE_USE_PREIMAGE"));
    assert_eq!(
        encode_err.reason(),
        &HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SingleUseDeclaredBytes,
            min_bytes: 1,
            max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
            actual_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1,
        }
    );
    let recovered_on_encode_err = encode_err.into_unconsumed_input();
    assert_eq!(recovered_on_encode_err, err_expected);

    let built_err = build_hashing_single_use_encode_error(Default::default());
    assert_eq!(
        built_err,
        build_hashing_single_use_encode_error(Default::default())
    );

    // Decode refusals leaving custodied_wrapper unconsumed
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let other_su_form = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 8,
        }),
    });
    let mismatch_prod = build_hashing_single_use_input_product(Default::default());
    assert_eq!(
        mismatch_prod.decode_receipt(build_decode_hashing_single_use_input_params(
            DecodeHashingSingleUseInputParamsOverrides {
                accepted_form: Some(other_su_form),
            },
        )),
        Err(HashingDeclarationError::FormDescriptorMismatch)
    );
    let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::OutputEmission),
    });
    assert!(
        mismatch_prod
            .into_unconsumed_single_use_wrapper()
            .commit(commit_params)
            .is_ok()
    );

    let corrupt_headers = vec![
        (
            "empty_header",
            Vec::new(),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::EmptyCanonicalEncoding,
        ),
        (
            "over_header_ceiling",
            vec![v1; MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES + 1],
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES,
                actual_encoded_bytes: MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES + 1,
            },
        ),
        (
            "unsupported_version",
            vec![2_u8, 1, 1, 1, 16, 0, 0, 0],
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: 2_u8,
            },
        ),
        (
            "truncated_header",
            vec![v1, 1, 1],
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::TruncatedCanonicalFrame {
                minimum_bytes: HASHING_SINGLE_USE_HEADER_BYTES,
                actual_bytes: 3,
            },
        ),
        (
            "trailing_header_byte",
            vec![v1, 1, 1, 16, 24, 0, 0, 0, 0xFF],
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::PayloadByteLengthMismatch {
                expected_bytes: HASHING_SINGLE_USE_HEADER_BYTES,
                actual_bytes: HASHING_SINGLE_USE_HEADER_BYTES + 1,
            },
        ),
        (
            "header_tag_mismatch",
            vec![v1, 2_u8, 1, 16, 24, 0, 0, 0],
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_desc),
                material: None,
            }),
            HashingDeclarationError::EncodedHeaderTagMismatch,
        ),
    ];

    for (label, bad_hdr, custodied_wrapper, expected_wrapper, expected_err) in corrupt_headers {
        let candidate = HashingSingleUseInputProduct {
            form: su_form,
            header_bytes: bad_hdr,
            custodied_wrapper,
        };
        assert_eq!(
            candidate.decode_receipt(build_decode_hashing_single_use_input_params(
                DecodeHashingSingleUseInputParamsOverrides {
                    accepted_form: Some(su_form),
                },
            )),
            Err(expected_err),
            "{label}"
        );
        let recovered = candidate.into_unconsumed_single_use_wrapper();
        assert_eq!(recovered, expected_wrapper, "{label}: wrapper preserved");
    }
} // single_use_input_product_preserves_unconsumed_custody_and_secret_free_diagnostics
