//! Unit tests for `CredentialProduct` and `SingleUseCredentialProduct` borrow-decoding receipt decoders, fallible single-use custody transition, `CR-07@v2` memory-only custody refusal, `CD-08@v2` grant-scope gating, and commit recovery.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_commit_params, build_single_use_commit_receipt, build_single_use_wrapper,
};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, canonical_eip2537_g1_bytes,
    canonical_eip2537_g2_bytes,
};
use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BLS12_381_EIP2537_G1_BYTES, CredentialForm,
    CredentialFormsError, CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, CredentialProductReceiptParamsOverrides, IdentityScope,
    SingleUseCredentialCommitErrorOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides,
    SingleUseCredentialProductReceiptParamsOverrides, build_credential_product,
    build_credential_product_constructor_params, build_credential_product_receipt_params,
    build_single_use_credential_commit_error, build_single_use_credential_product,
    build_single_use_credential_product_receipt_params,
};

/// Covers: CD-08@v2, CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-CREDENTIAL-DECODE-FORM-MISMATCH@v2, BRANCH-CREDENTIAL-DECODE-WRAPPER-INSPECT-REFUSAL@v2, BRANCH-CREDENTIAL-DECODE-UNSUPPORTED-VERSION, BRANCH-CREDENTIAL-DECODE-CODEC-REFUSAL@v2, BRANCH-CREDENTIAL-DECODE-WIRE-OR-DIGEST-REFUSAL@v2, BRANCH-CREDENTIAL-DECODE-ZERO-OR-PADDING-REFUSAL@v2, BRANCH-CREDENTIAL-DECODE-VALID@v2, BRANCH-CREDENTIAL-INTO-SINGLE-USE-WRAPPER-REFUSAL, BRANCH-CREDENTIAL-INTO-SINGLE-USE@v2, BRANCH-CREDENTIAL-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-CREDENTIAL-GRANT-ADMITTED-ASSET-SCOPE@v2, BRANCH-SINGLE-USE-CREDENTIAL-GRANT-REFUSED-ENTITLEMENT-SCOPE@v2, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-REFUSED@v2, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-SUCCESS@v2, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: CredentialProduct and SingleUseCredentialProduct decode_receipt enforces form, wrapper classification/scope, leading V1 encoding-version tag, ABI framing, wire header, non-zero digest, non-zero points/preimage, and EIP-2537 padding; fallibly transitions into single-use (refusing SecretFormMismatch without panicking); refuses persistent custody exposure; gates holder-assisted grants on Asset; and recovers unconsumed self on refused commit.
/// Arrange: built Asset and Entitlement CredentialProduct and SingleUseCredentialProduct instances alongside raw products with wrong SecretMaterialKind/SingleUseScope, unsupported version bytes 0_u8 and 9_u8, V1-prefixed truncated wire bytes, mismatched header wire codes, zero digest, zero point, and dirty EIP-2537 padding.
/// Act: invoke decode_receipt across all refusal and valid forms, transition valid and misclassified CredentialProduct instances via into_single_use and from_credential, call expose_for_custody and admit_holder_assisted_grant, refuse DurableStoreCustody and Entitlement grant commits with reason() and into_unconsumed recovery, and commit under HolderAssistedGrantEmission and OutputEmission.
/// Assert: every refusal returns its exact CredentialFormsError, all seven valid forms round-trip on both wrappers, into_single_use/from_credential preserve valid content and surface SecretFormMismatch intact on misclassified wrappers, expose_for_custody refuses MemoryOnly persistence, Asset admits and Entitlement refuses grant authorship, both refused commits equal their whole expected SingleUseCredentialCommitError before into_unconsumed() recovers constant-time-equal SingleUseCredentialProduct instances, and both final commits equal their whole expected SingleUseCommitReceipt.
#[test]
fn credential_decode_receipt_single_use_transition_custody_grant_and_commit_enforce_invariants() {
    // Arrange
    let form = CredentialProductFormDescriptor::BonehBoyenBls12_381Asset;
    let ent_form = CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement;
    let schema = form.schema().expect("BLS12-381 credential schema");
    let valid_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let valid_su_asset =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let expected_su_asset =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let valid_su_ent =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });
    let expected_su_ent =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });

    let cred_receipt =
        build_credential_product_receipt_params(CredentialProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let cred_mismatch_receipt =
        build_credential_product_receipt_params(CredentialProductReceiptParamsOverrides {
            accepted_form: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        });
    let su_receipt = build_single_use_credential_product_receipt_params(
        SingleUseCredentialProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );

    let canonical_bytes = valid_cred.encoding.expose_secret_bytes().to_vec();
    let canonical_len = canonical_bytes.len();
    let wrong_secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: canonical_len,
    };
    let wrong_kind_cred = CredentialProduct {
        form_descriptor: form,
        encoding: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(wrong_secret_form),
            secret_bytes: Some(canonical_bytes.clone()),
        }),
    };
    let cred_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: canonical_len,
    };
    let wrong_scope_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: cred_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(cred_secret_form),
                    secret_bytes: Some(canonical_bytes),
                },
            ))),
        }),
    };
    let one_byte_cred_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 1,
    };
    let bad_version_cred = CredentialProduct {
        form_descriptor: form,
        encoding: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(one_byte_cred_form),
            secret_bytes: Some(vec![0_u8]),
        }),
    };
    let bad_version_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: one_byte_cred_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(one_byte_cred_form),
                    secret_bytes: Some(vec![9_u8]),
                },
            ))),
        }),
    };
    let truncated_bytes = prepend_v1_tag(vec![0_u8; EVM_ABI_WORD_BYTES]);
    let truncated_cred = CredentialProduct {
        form_descriptor: form,
        encoding: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: truncated_bytes.len(),
            }),
            secret_bytes: Some(truncated_bytes),
        }),
    };

    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let g1_vec = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec();
    let g2_vec = canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec();
    let framed_cred_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: BLS12_381_CREDENTIAL_ENCODED_BYTES,
    };
    let asset_framed_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: framed_cred_form,
    };
    let mismatch_cf_cred = CredentialProduct {
        form_descriptor: form,
        encoding: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(framed_cred_form),
            secret_bytes: Some(encode_versioned_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Entitlement.wire_code()),
                    FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(g1_vec.clone()),
                    FieldValue::Bytes(g2_vec.clone()),
                ],
            )),
        }),
    };
    let zero_digest_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_cred_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            FieldValue::Bytes(g1_vec.clone()),
                            FieldValue::Bytes(g2_vec.clone()),
                        ],
                    )),
                },
            ))),
        }),
    };
    let zero_point_cred = CredentialProduct {
        form_descriptor: form,
        encoding: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(framed_cred_form),
            secret_bytes: Some(encode_versioned_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                    FieldValue::Bytes(g2_vec.clone()),
                ],
            )),
        }),
    };
    let mut dirty_g2 = g2_vec;
    dirty_g2[64] = 0x77;
    let dirty_pad_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_cred_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes(g1_vec),
                            FieldValue::Bytes(dirty_g2),
                        ],
                    )),
                },
            ))),
        }),
    };

    // Act
    let form_mismatch_err = valid_cred.decode_receipt(cred_mismatch_receipt);
    let cred_wrapper_err = wrong_kind_cred.decode_receipt(cred_receipt);
    let su_wrapper_err = wrong_scope_su.decode_receipt(su_receipt);
    let cred_bad_ver_err = bad_version_cred.decode_receipt(cred_receipt);
    let su_bad_ver_err = bad_version_su.decode_receipt(su_receipt);
    let truncated_err = truncated_cred.decode_receipt(cred_receipt);
    let mismatch_cf_err = mismatch_cf_cred.decode_receipt(cred_receipt);
    let zero_digest_err = zero_digest_su.decode_receipt(su_receipt);
    let zero_point_err = zero_point_cred.decode_receipt(cred_receipt);
    let dirty_pad_err = dirty_pad_su.decode_receipt(su_receipt);

    let into_su_refusal = wrong_kind_cred.clone().into_single_use();
    let from_cred_refusal = SingleUseCredentialProduct::from_credential(wrong_kind_cred);

    let cred_custody_err = valid_cred.expose_for_custody().map(<[u8]>::to_vec);
    let su_custody_err = valid_su_asset.expose_for_custody().map(<[u8]>::to_vec);
    let asset_grant_ok = valid_su_asset.admit_holder_assisted_grant();
    let ent_grant_err = valid_su_ent.admit_holder_assisted_grant();

    let transitioned_into = valid_cred.clone().into_single_use();
    let transitioned_from = SingleUseCredentialProduct::from_credential(valid_cred);

    let durable_refusal = valid_su_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly DecryptedCredential refuses DurableStoreCustody");
    let expected_durable_refusal =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::SecretWrapper(
                    SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                        material_kind: SecretMaterialKind::DecryptedCredential,
                    },
                ),
            )),
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    assert_eq!(durable_refusal, expected_durable_refusal);
    assert_eq!(
        durable_refusal.reason(),
        &CredentialFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        ))
    );
    let recovered_asset = durable_refusal.into_unconsumed();
    assert_eq!(recovered_asset, expected_su_asset);
    let grant_receipt = recovered_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect("Asset credential commits under HolderAssistedGrantEmission");

    let ent_refusal = valid_su_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Entitlement credential refuses HolderAssistedGrantEmission");
    let expected_ent_refusal =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::EntitlementScope,
                },
            )),
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    assert_eq!(ent_refusal, expected_ent_refusal);
    let recovered_ent = ent_refusal.into_unconsumed();
    assert_eq!(recovered_ent, expected_su_ent);
    let emission_receipt = recovered_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("Entitlement credential commits under OutputEmission");

    let round_trips = CredentialProductFormDescriptor::ALL.map(|variant| {
        let params = build_credential_product_constructor_params(
            CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(variant),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let cred = CredentialProduct::try_new(params).expect("valid cred");
        let cred_decoded = cred.decode_receipt(build_credential_product_receipt_params(
            CredentialProductReceiptParamsOverrides {
                accepted_form: Some(variant),
            },
        ));
        let su = cred.into_single_use().expect("valid single-use transition");
        let su_decoded = su.decode_receipt(build_single_use_credential_product_receipt_params(
            SingleUseCredentialProductReceiptParamsOverrides {
                accepted_form: Some(variant),
            },
        ));
        (expected_view, cred_decoded, su_decoded)
    });

    // Assert
    assert_eq!(
        form_mismatch_err,
        Err(CredentialFormsError::CredentialProductFormMismatch {
            expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            actual_form: form,
        })
    );
    assert_eq!(
        cred_wrapper_err,
        Err(CredentialFormsError::CredentialMaterialMismatch {
            expected_kind: SecretMaterialKind::DecryptedCredential,
            actual_kind: SecretMaterialKind::IssuanceSecret,
        })
    );
    assert_eq!(
        su_wrapper_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: cred_secret_form,
                },
                actual_form: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: cred_secret_form,
                },
            }
        ))
    );
    assert_eq!(
        cred_bad_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        su_bad_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        truncated_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: 0,
            }
        ))
    );
    assert_eq!(
        mismatch_cf_err,
        Err(CredentialFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(CredentialFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        zero_point_err,
        Err(CredentialFormsError::ZeroCredentialComponent)
    );
    assert_eq!(
        dirty_pad_err,
        Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding)
    );

    let expected_transition_err = Err(CredentialFormsError::SingleUseWrapper(
        SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: cred_secret_form,
            actual_secret_form: wrong_secret_form,
        },
    ));
    assert_eq!(into_su_refusal, expected_transition_err);
    assert_eq!(from_cred_refusal, expected_transition_err);

    assert_eq!(
        cred_custody_err,
        Err(CredentialFormsError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        ))
    );
    assert_eq!(
        su_custody_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                }
            )
        ))
    );
    assert_eq!(asset_grant_ok, Ok(form));
    assert_eq!(
        ent_grant_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }
        ))
    );
    assert_eq!(
        transitioned_into,
        Ok(build_single_use_credential_product(
            SingleUseCredentialProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            }
        ))
    );
    assert_eq!(
        transitioned_from,
        Ok(build_single_use_credential_product(
            SingleUseCredentialProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            }
        ))
    );
    assert_eq!(
        grant_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BLS12_381_CREDENTIAL_ENCODED_BYTES,
                },
            }),
            commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        })
    );
    assert_eq!(
        emission_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BLS12_381_CREDENTIAL_ENCODED_BYTES,
                },
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        })
    );
    for (expected_view, cred_decoded, su_decoded) in round_trips {
        assert_eq!(cred_decoded, Ok(expected_view.clone()));
        assert_eq!(su_decoded, Ok(expected_view));
    }
} // credential_decode_receipt_single_use_transition_custody_grant_and_commit_enforce_invariants
