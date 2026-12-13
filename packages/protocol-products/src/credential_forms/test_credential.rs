//! Unit tests for `CredentialProduct` and `SingleUseCredentialProduct` borrow-decoding receipt decoders, single-use custody transition, `CR-07` memory-only custody refusal, `CD-08` grant-scope gating, and commit recovery.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError, build_single_use_commit_params,
    build_single_use_commit_receipt,
};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, canonical_eip2537_g1_bytes,
    canonical_eip2537_g2_bytes,
};
use super::mock_malformed::{
    encode_raw_evm_frame, wrap_raw_secret_bytes, wrap_raw_single_use_bytes,
};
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

/// Covers: CD-08, CR-07, CR-08, XA-01, BRANCH-CREDENTIAL-DECODE-FORM-MISMATCH, BRANCH-CREDENTIAL-DECODE-WRAPPER-INSPECT-REFUSAL, BRANCH-CREDENTIAL-DECODE-CODEC-REFUSAL, BRANCH-CREDENTIAL-DECODE-WIRE-OR-DIGEST-REFUSAL, BRANCH-CREDENTIAL-DECODE-ZERO-OR-PADDING-REFUSAL, BRANCH-CREDENTIAL-DECODE-VALID, BRANCH-CREDENTIAL-INTO-SINGLE-USE, BRANCH-CREDENTIAL-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-CREDENTIAL-GRANT-ADMITTED-ASSET-SCOPE, BRANCH-SINGLE-USE-CREDENTIAL-GRANT-REFUSED-ENTITLEMENT-SCOPE, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-REFUSED, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-SUCCESS, BRANCH-SINGLE-USE-CREDENTIAL-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: CredentialProduct and SingleUseCredentialProduct decode_receipt enforces form, wrapper classification/scope, ABI framing, wire header, non-zero digest, non-zero points/preimage, and EIP-2537 padding; transitions into single-use without copying; refuses persistent custody exposure; gates holder-assisted grants on AssetScope; and recovers unconsumed self on refused commit.
/// Arrange: built AssetScope and EntitlementScope CredentialProduct and SingleUseCredentialProduct instances alongside raw products with wrong SecretMaterialKind/SingleUseScope, truncated wire bytes, unknown/mismatched header wire codes, zero digest, zero point, and dirty EIP-2537 padding.
/// Act: invoke decode_receipt across all refusal and valid forms, transition CredentialProduct via into_single_use and from_credential, call expose_for_custody and admit_holder_assisted_grant, refuse DurableStoreCustody and EntitlementScope grant commits with into_unconsumed recovery, and commit under HolderAssistedGrantEmission and OutputEmission.
/// Assert: every refusal returns its exact CredentialFormsError, all six valid forms round-trip on both wrappers, into_single_use/from_credential preserve content, expose_for_custody refuses MemoryOnly persistence, AssetScope admits and EntitlementScope refuses grant authorship, both refused commits equal their whole expected SingleUseCredentialCommitError before into_unconsumed() recovers constant-time-equal SingleUseCredentialProduct instances, and both final commits equal their whole expected SingleUseCommitReceipt.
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
            accepted_form: Some(CredentialProductFormDescriptor::C12MpAsset),
        });
    let su_receipt = build_single_use_credential_product_receipt_params(
        SingleUseCredentialProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );

    let canonical_bytes = valid_cred.encoding.expose_secret_bytes().to_vec();
    let canonical_len = canonical_bytes.len();
    let wrong_kind_cred = CredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::IssuanceSecret,
            canonical_bytes.clone(),
        ),
    };
    let wrong_scope_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::EntitlementScope,
            SecretMaterialKind::DecryptedCredential,
            canonical_bytes,
        ),
    };
    let truncated_cred = CredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::DecryptedCredential,
            vec![0_u8; EVM_ABI_WORD_BYTES],
        ),
    };

    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let g1_vec = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec();
    let g2_vec = canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec();
    let mismatch_cf_cred = CredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::DecryptedCredential,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Entitlement.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(g1_vec.clone()),
                    FieldValue::Bytes(g2_vec.clone()),
                ],
            ),
        ),
    };
    let zero_digest_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DecryptedCredential,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    FieldValue::Bytes(g1_vec.clone()),
                    FieldValue::Bytes(g2_vec.clone()),
                ],
            ),
        ),
    };
    let zero_point_cred = CredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::DecryptedCredential,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                    FieldValue::Bytes(g2_vec.clone()),
                ],
            ),
        ),
    };
    let mut dirty_g2 = g2_vec;
    dirty_g2[64] = 0x77;
    let dirty_pad_su = SingleUseCredentialProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DecryptedCredential,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(g1_vec),
                    FieldValue::Bytes(dirty_g2),
                ],
            ),
        ),
    };

    // Act
    let form_mismatch_err = valid_cred.decode_receipt(cred_mismatch_receipt);
    let cred_wrapper_err = wrong_kind_cred.decode_receipt(cred_receipt);
    let su_wrapper_err = wrong_scope_su.decode_receipt(su_receipt);
    let truncated_err = truncated_cred.decode_receipt(cred_receipt);
    let mismatch_cf_err = mismatch_cf_cred.decode_receipt(cred_receipt);
    let zero_digest_err = zero_digest_su.decode_receipt(su_receipt);
    let zero_point_err = zero_point_cred.decode_receipt(cred_receipt);
    let dirty_pad_err = dirty_pad_su.decode_receipt(su_receipt);

    let cred_custody_err = valid_cred.expose_for_custody().map(<[u8]>::to_vec);
    let su_custody_err = valid_su_asset.expose_for_custody().map(<[u8]>::to_vec);
    let asset_grant_ok = valid_su_asset.admit_holder_assisted_grant();
    let ent_grant_err = valid_su_ent.admit_holder_assisted_grant();

    let transitioned_into = valid_cred.clone().into_single_use();
    let transitioned_from = SingleUseCredentialProduct::from_credential(valid_cred);
    let transition_matches =
        transitioned_into == valid_su_asset && transitioned_from == valid_su_asset;

    let durable_refusal = valid_su_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly DecryptedCredential refuses DurableStoreCustody");
    let durable_refusal_matches = durable_refusal
        == build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            )),
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    let recovered_asset = durable_refusal.into_unconsumed();
    let recovered_asset_matches = recovered_asset == expected_su_asset;
    let grant_receipt = recovered_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect("AssetScope credential commits under HolderAssistedGrantEmission");

    let ent_refusal = valid_su_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("EntitlementScope credential refuses HolderAssistedGrantEmission");
    let ent_refusal_matches = ent_refusal
        == build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }),
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    let recovered_ent = ent_refusal.into_unconsumed();
    let recovered_ent_matches = recovered_ent == expected_su_ent;
    let emission_receipt = recovered_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("EntitlementScope credential commits under OutputEmission");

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
        let su = cred.into_single_use();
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
            expected_form: CredentialProductFormDescriptor::C12MpAsset,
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
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: canonical_len,
                    },
                },
                actual_form: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: canonical_len,
                    },
                },
            }
        ))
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
    assert!(transition_matches);
    assert!(durable_refusal_matches);
    assert!(recovered_asset_matches);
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
    assert!(ent_refusal_matches);
    assert!(recovered_ent_matches);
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
