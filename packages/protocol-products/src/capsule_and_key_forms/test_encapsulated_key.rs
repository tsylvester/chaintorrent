//! Unit tests for `EncapsulatedKeyProduct` and `SingleUseEncapsulatedKeyProduct` encoding, non-consuming receipt decoding, single-use custody transitions, `CR-07` memory-only custody refusal, and consuming single-use commit/recovery.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError, build_single_use_commit_params,
    build_single_use_commit_receipt,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use subtle::ConstantTimeEq;

use crate::credential_forms::{
    CredentialForm, CredentialFormsDomain, CredentialFormsError, IdentityScope,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::wrap_derived_key_bytes;
use super::mock_malformed::{
    NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, encode_versioned_raw_evm_frame, make_derived_key_form,
    make_piece_group_key_form, prepend_version_tag, strip_version_tag, wrap_raw_secret_bytes,
    wrap_raw_single_use_bytes,
};
use super::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsEncodingVersion, CapsuleAndKeyFormsError,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParamsOverrides, EncapsulatedKeyProductReceiptParamsOverrides,
    EncapsulatedKeyViewOverrides, SingleUseEncapsulatedKeyCommitErrorOverrides,
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductReceiptParamsOverrides, build_encapsulated_key_product,
    build_encapsulated_key_product_constructor_params,
    build_encapsulated_key_product_receipt_params, build_encapsulated_key_view,
    build_single_use_encapsulated_key_commit_error, build_single_use_encapsulated_key_product,
    build_single_use_encapsulated_key_product_constructor_params,
    build_single_use_encapsulated_key_product_receipt_params,
};

/// Covers: CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-FORM-MISMATCH@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-LENGTH-MISMATCH@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-ZERO-KEY@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-VALID@v2, BRANCH-ENCAPSULATED-KEY-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: EncapsulatedKeyProduct::try_new and SingleUseEncapsulatedKeyProduct::try_new refuse form mismatch, non-DerivedKeyMaterial secret classification, wrong key byte width, and all-zero key material, and V1-version-encode all 7 EncapsulatedKeyFormDescriptor variants round-tripping through borrow-decoding decode_receipt.
/// Arrange: mismatched form/view params, PieceGroupKey-classified key_material params, 32B-under-64B-form length-mismatch params, all-zero 64B key_material params, and valid params across all 7 EncapsulatedKeyFormDescriptor variants.
/// Act: invoke try_new on both multi-use and single-use products across all invalid inputs and encode/inspect/decode across all 7 valid variants.
/// Assert: every invalid input returns its exact CapsuleAndKeyFormsError variant on both product wrappers, and all 7 valid forms round-trip with exact form_descriptor() and constant-time view equality without consuming either wrapper.
#[test]
fn encapsulated_key_products_enforce_material_width_and_nonzero_guards_and_round_trip_all_seven_forms()
 {
    // Arrange
    let mismatch_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
        ..EncapsulatedKeyViewOverrides::default()
    });
    let wrong_kind_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: None,
        key_material: Some(wrap_raw_secret_bytes(
            make_piece_group_key_form,
            vec![0x42_u8; C12_MP_ENCAPSULATED_KEY_BYTES],
        )),
    });
    let wrong_len_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
        parameter_set_digest: None,
        key_material: Some(wrap_derived_key_bytes(vec![0x42_u8; 32])),
    });
    let zero_key_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: None,
        key_material: Some(wrap_derived_key_bytes(vec![
            0_u8;
            C12_MP_ENCAPSULATED_KEY_BYTES
        ])),
    });

    // Act
    let multi_mismatch =
        EncapsulatedKeyProduct::try_new(build_encapsulated_key_product_constructor_params(
            EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(mismatch_view.clone()),
            },
        ));
    let single_mismatch = SingleUseEncapsulatedKeyProduct::try_new(
        build_single_use_encapsulated_key_product_constructor_params(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(mismatch_view),
            },
        ),
    );
    let wrong_kind_err =
        EncapsulatedKeyProduct::try_new(build_encapsulated_key_product_constructor_params(
            EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(wrong_kind_view),
            },
        ));
    let wrong_len_err = SingleUseEncapsulatedKeyProduct::try_new(
        build_single_use_encapsulated_key_product_constructor_params(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                view: Some(wrong_len_view),
            },
        ),
    );
    let zero_key_err =
        EncapsulatedKeyProduct::try_new(build_encapsulated_key_product_constructor_params(
            EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(zero_key_view),
            },
        ));

    // Assert
    assert_eq!(
        multi_mismatch,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
            expected_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            actual_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        single_mismatch,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
            expected_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            actual_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::DerivedKeyMaterial,
            actual_kind: SecretMaterialKind::PieceGroupKey,
        })
    );
    assert_eq!(
        wrong_len_err,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyByteLengthMismatch {
            expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        zero_key_err,
        Err(CapsuleAndKeyFormsError::ZeroEncapsulatedKey)
    );

    for form in EncapsulatedKeyFormDescriptor::ALL {
        let expected_view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
            form_descriptor: Some(form),
            ..EncapsulatedKeyViewOverrides::default()
        });
        let multi =
            EncapsulatedKeyProduct::try_new(build_encapsulated_key_product_constructor_params(
                EncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(expected_view.clone()),
                },
            ))
            .expect("valid EncapsulatedKeyProduct");
        let single = SingleUseEncapsulatedKeyProduct::try_new(
            build_single_use_encapsulated_key_product_constructor_params(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(expected_view.clone()),
                },
            ),
        )
        .expect("valid SingleUseEncapsulatedKeyProduct");

        assert_eq!(multi.form_descriptor(), form);
        assert_eq!(single.form_descriptor(), form);

        let decoded_multi = multi
            .decode_receipt(build_encapsulated_key_product_receipt_params(
                EncapsulatedKeyProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("multi decode_receipt");
        let decoded_single = single
            .decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
                SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("single decode_receipt");

        assert_eq!(decoded_multi, expected_view);
        assert_eq!(decoded_single, expected_view);
    }
} // encapsulated_key_products_enforce_material_width_and_nonzero_guards_and_round_trip_all_seven_forms

/// Covers: CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-ENCAPSULATED-KEY-DECODE-FORM-MISMATCH@v2, BRANCH-ENCAPSULATED-KEY-DECODE-WRAPPER-INSPECT-REFUSAL@v2, BRANCH-ENCAPSULATED-KEY-DECODE-UNSUPPORTED-VERSION, BRANCH-ENCAPSULATED-KEY-DECODE-CODEC-REFUSAL@v2, BRANCH-ENCAPSULATED-KEY-DECODE-WIRE-OR-DIGEST-REFUSAL@v2, BRANCH-ENCAPSULATED-KEY-DECODE-ZERO-KEY@v2
/// Contract: decode_receipt on EncapsulatedKeyProduct and SingleUseEncapsulatedKeyProduct borrows self without consuming it and refuses form mismatch, wrong wrapper material kind or SingleUseScope, unsupported encoding-version wire bytes, V1-prefixed 16-byte truncated head frames, unknown/mismatched wire headers, zero parameter_set_digest, and all-zero key bytes.
/// Arrange: valid C12MpCat5Asset products alongside corrupted wrapper-kind, wrapper-scope, 0_u8 and 9_u8 versioned, V1-prefixed 16-byte truncated wire, unknown/mismatched header, zero-digest, and zero-key instances under C12MpCat5Asset and BonehBoyenBls12_381Asset.
/// Act: invoke decode_receipt across each refusal case without consuming self.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError (including UnsupportedEncodingVersion, CanonicalCodecError::TruncatedField on V1-prefixed 16-byte ABI slices, and SingleUseWrapperError::ReceiptFormMismatch on scope mismatch).
#[test]
fn encapsulated_key_decode_receipt_refuses_wrapper_version_codec_header_digest_and_zero_key_corruptions()
 {
    // Arrange
    let form_c12 = EncapsulatedKeyFormDescriptor::C12MpCat5Asset;
    let schema_c12 = form_c12.schema().expect("C12MpCat5Asset schema");
    let valid_multi =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_c12),
            view: None,
        });
    let canonical_c12 = valid_multi.encoding.expose_secret_bytes().to_vec();
    let canonical_c12_abi = strip_version_tag(&canonical_c12);
    let multi_receipt = build_encapsulated_key_product_receipt_params(
        EncapsulatedKeyProductReceiptParamsOverrides {
            accepted_form: Some(form_c12),
        },
    );
    let single_receipt = build_single_use_encapsulated_key_product_receipt_params(
        SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
            accepted_form: Some(form_c12),
        },
    );

    let wrong_kind_multi = EncapsulatedKeyProduct {
        form_descriptor: form_c12,
        encoding: wrap_raw_secret_bytes(make_piece_group_key_form, canonical_c12.clone()),
    };
    let wrong_scope_single = SingleUseEncapsulatedKeyProduct {
        form_descriptor: form_c12,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::Unscoped,
            make_derived_key_form,
            canonical_c12,
        ),
    };
    let bad_ver_multi = EncapsulatedKeyProduct {
        form_descriptor: form_c12,
        encoding: wrap_derived_key_bytes(prepend_version_tag(0_u8, &canonical_c12_abi)),
    };
    let bad_ver_single = SingleUseEncapsulatedKeyProduct {
        form_descriptor: form_c12,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            make_derived_key_form,
            prepend_version_tag(9_u8, &canonical_c12_abi),
        ),
    };
    let truncated_single = SingleUseEncapsulatedKeyProduct {
        form_descriptor: form_c12,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            make_derived_key_form,
            prepend_version_tag(
                CapsuleAndKeyFormsEncodingVersion::V1.wire_code(),
                &[0xAA_u8; 16],
            ),
        ),
    };
    let wire_fields = |cf, scope, digest, key| {
        vec![
            FieldValue::Uint8(cf),
            FieldValue::Uint8(scope),
            FieldValue::Bytes64(digest),
            FieldValue::Bytes64(key),
        ]
    };
    let key_bytes = [0x71_u8; BYTES64_IDENTIFIER_BYTES];
    let c12_cf = CredentialForm::C12MpCat5Asset.wire_code();
    let bls_cf = CredentialForm::BonehBoyenBls12_381Asset.wire_code();
    let asset = IdentityScope::Asset.wire_code();
    let ent = IdentityScope::Entitlement.wire_code();
    let wire_corruptions: [(Vec<FieldValue>, CapsuleAndKeyFormsError); 5] = [
        (
            wire_fields(0_u8, asset, NON_ZERO_DIGEST_BYTES, key_bytes),
            CapsuleAndKeyFormsError::CredentialForms(CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 0,
            }),
        ),
        (
            wire_fields(bls_cf, asset, NON_ZERO_DIGEST_BYTES, key_bytes),
            CapsuleAndKeyFormsError::CredentialFormMismatch {
                expected_form: CredentialForm::C12MpCat5Asset,
                actual_form: CredentialForm::BonehBoyenBls12_381Asset,
            },
        ),
        (
            wire_fields(c12_cf, ent, NON_ZERO_DIGEST_BYTES, key_bytes),
            CapsuleAndKeyFormsError::IdentityScopeMismatch {
                expected_scope: IdentityScope::Asset,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            wire_fields(c12_cf, asset, ZERO_BYTES64, key_bytes),
            CapsuleAndKeyFormsError::DeploymentIdentity(
                DeploymentIdentityError::ZeroParameterSetDigest,
            ),
        ),
        (
            wire_fields(c12_cf, asset, NON_ZERO_DIGEST_BYTES, ZERO_BYTES64),
            CapsuleAndKeyFormsError::ZeroEncapsulatedKey,
        ),
    ];

    let form_bls = EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset;
    let schema_bls = form_bls.schema().expect("BLS12-381 EK schema");
    let zero_key_bls = SingleUseEncapsulatedKeyProduct {
        form_descriptor: form_bls,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            make_derived_key_form,
            encode_versioned_raw_evm_frame(
                &schema_bls,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                    FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                    FieldValue::Bytes(vec![0_u8; BLS12_381_GT_ENCAPSULATED_KEY_BYTES]),
                ],
            ),
        ),
    };

    // Act
    let mismatch_err = valid_multi.decode_receipt(build_encapsulated_key_product_receipt_params(
        EncapsulatedKeyProductReceiptParamsOverrides {
            accepted_form: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
        },
    ));
    let wrong_kind_err = wrong_kind_multi.decode_receipt(multi_receipt);
    let wrong_scope_err = wrong_scope_single.decode_receipt(single_receipt);
    let bad_ver_multi_err = bad_ver_multi.decode_receipt(multi_receipt);
    let bad_ver_single_err = bad_ver_single.decode_receipt(single_receipt);
    let truncated_err = truncated_single.decode_receipt(single_receipt);
    let wire_outcomes: Vec<_> = wire_corruptions
        .into_iter()
        .map(|(fields, expected_err)| {
            let product = EncapsulatedKeyProduct {
                form_descriptor: form_c12,
                encoding: wrap_derived_key_bytes(encode_versioned_raw_evm_frame(
                    &schema_c12,
                    fields,
                )),
            };
            (product.decode_receipt(multi_receipt), Err(expected_err))
        })
        .collect();
    let zero_key_bls_err =
        zero_key_bls.decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(form_bls),
            },
        ));

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
            expected_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            actual_form: form_c12,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::DerivedKeyMaterial,
            actual_kind: SecretMaterialKind::PieceGroupKey,
        })
    );
    let secret_form_193 = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
    };
    assert_eq!(
        wrong_scope_err,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: secret_form_193,
                },
                actual_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: secret_form_193,
                },
            }
        ))
    );
    assert_eq!(
        bad_ver_multi_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        bad_ver_single_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        truncated_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    for (actual, expected) in wire_outcomes {
        assert_eq!(actual, expected);
    }
    assert_eq!(
        zero_key_bls_err,
        Err(CapsuleAndKeyFormsError::ZeroEncapsulatedKey)
    );
} // encapsulated_key_decode_receipt_refuses_wrapper_version_codec_header_digest_and_zero_key_corruptions

/// Covers: CR-07@v2, BRANCH-ENCAPSULATED-KEY-INTO-SINGLE-USE-WRAPPER-REFUSAL, BRANCH-ENCAPSULATED-KEY-INTO-SINGLE-USE@v2, BRANCH-ENCAPSULATED-KEY-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-REFUSED@v2, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-SUCCESS@v2, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: EncapsulatedKeyProduct fallibly transitions into SingleUseEncapsulatedKeyProduct via into_single_use and from_encapsulated_key (surfacing SingleUseWrapperError on wrapper secret-form mismatch), both wrappers refuse expose_for_custody as MemoryOnly DerivedKeyMaterial, refused commits (DurableStoreCustody and Entitlement HolderAssistedGrantEmission) return whole SingleUseEncapsulatedKeyCommitError values exposing reason() and preserving the constant-time-equal unconsumed product via into_unconsumed(), and admitted commits (OutputEmission and Asset HolderAssistedGrantEmission) return whole SingleUseCommitReceipt values.
/// Arrange: Asset C12MpCat5Asset and Entitlement AlternativeDDualEntitlement EncapsulatedKeyProduct and SingleUseEncapsulatedKeyProduct instances, a wrong-material-kind EncapsulatedKeyProduct for transition-refusal proof, plus expected SingleUseEncapsulatedKeyCommitError and SingleUseCommitReceipt fixtures.
/// Act: evaluate into_single_use and from_encapsulated_key on wrong-kind and valid products, expose_for_custody on both wrappers, refused DurableStoreCustody and Entitlement HolderAssistedGrantEmission commits with reason() and into_unconsumed() recovery, and admitted Asset HolderAssistedGrantEmission and Entitlement OutputEmission commits.
/// Assert: wrong-kind transition surfaces SingleUseWrapperError::SecretFormMismatch, valid transitioned single-use products compare constant-time equal to direct single-use products, expose_for_custody returns exact MemoryOnlySecretPersistenceRefused errors, both refused commits equal the whole expected SingleUseEncapsulatedKeyCommitError and recover constant-time-equal unconsumed products via into_unconsumed(), and both admitted commits equal the whole expected SingleUseCommitReceipt.
#[test]
fn encapsulated_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants()
{
    // Arrange
    let asset_form = EncapsulatedKeyFormDescriptor::C12MpCat5Asset;
    let ent_form = EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement;
    let secret_form_193 = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
    };
    let wrong_secret_form_193 = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
    };

    let multi_asset =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(asset_form),
            view: None,
        });
    let wrong_kind_multi = EncapsulatedKeyProduct {
        form_descriptor: asset_form,
        encoding: wrap_raw_secret_bytes(
            make_piece_group_key_form,
            vec![0x55_u8; BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES],
        ),
    };
    let expected_su_asset = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(asset_form),
            view: None,
        },
    );
    let multi_ent =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });
    let expected_su_ent = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        },
    );

    let expected_durable_reason =
        CapsuleAndKeyFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DerivedKeyMaterial,
            },
        ));
    let expected_durable_err = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: Some(expected_durable_reason.clone()),
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        },
    );
    let expected_grant_reason = CapsuleAndKeyFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        },
    );
    let expected_grant_err = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: Some(expected_grant_reason.clone()),
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        },
    );
    let expected_grant_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: secret_form_193,
        }),
        commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
    });
    let expected_output_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: secret_form_193,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        });

    // Act
    let into_refusal = wrong_kind_multi.clone().into_single_use();
    let from_refusal = SingleUseEncapsulatedKeyProduct::from_encapsulated_key(wrong_kind_multi);
    let multi_custody = multi_asset.expose_for_custody().map(<[u8]>::to_vec);
    let su_asset = multi_asset
        .into_single_use()
        .expect("valid into_single_use");
    let su_ent = SingleUseEncapsulatedKeyProduct::from_encapsulated_key(multi_ent)
        .expect("valid from_encapsulated_key");
    let su_custody = su_asset.expose_for_custody().map(<[u8]>::to_vec);

    let su_asset_matches = su_asset.ct_eq(&expected_su_asset).unwrap_u8();
    let su_ent_matches = su_ent.ct_eq(&expected_su_ent).unwrap_u8();

    let asset_grant_commit = su_asset.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        },
    ));

    let durable_refusal = su_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly DerivedKeyMaterial refuses DurableStoreCustody");
    let durable_err_matches = durable_refusal == expected_durable_err;
    let durable_reason_matches = durable_refusal.reason() == &expected_durable_reason;
    let recovered_after_durable = durable_refusal.into_unconsumed();
    let recovered_durable_ct = recovered_after_durable.ct_eq(&expected_su_ent).unwrap_u8();

    let grant_refusal = recovered_after_durable
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Entitlement refuses HolderAssistedGrantEmission");
    let grant_err_matches = grant_refusal == expected_grant_err;
    let grant_reason_matches = grant_refusal.reason() == &expected_grant_reason;
    let recovered_after_grant = grant_refusal.into_unconsumed();
    let recovered_grant_ct = recovered_after_grant.ct_eq(&expected_su_ent).unwrap_u8();

    let ent_output_commit = recovered_after_grant.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));

    // Assert
    let expected_transition_err = Err(CapsuleAndKeyFormsError::SingleUseWrapper(
        SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: secret_form_193,
            actual_secret_form: wrong_secret_form_193,
        },
    ));
    assert_eq!(into_refusal, expected_transition_err);
    assert_eq!(from_refusal, expected_transition_err);
    assert_eq!(su_asset_matches, 1);
    assert_eq!(su_ent_matches, 1);
    assert_eq!(
        multi_custody,
        Err(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DerivedKeyMaterial,
            }
        ))
    );
    assert_eq!(
        su_custody,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DerivedKeyMaterial,
                }
            )
        ))
    );
    assert_eq!(asset_grant_commit, Ok(expected_grant_receipt));
    assert!(durable_err_matches);
    assert!(durable_reason_matches);
    assert_eq!(recovered_durable_ct, 1);
    assert!(grant_err_matches);
    assert!(grant_reason_matches);
    assert_eq!(recovered_grant_ct, 1);
    assert_eq!(ent_output_commit, Ok(expected_output_receipt));
} // encapsulated_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants
