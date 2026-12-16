//! Unit tests for `IssuanceSecretProduct` borrow-decoding receipt decoder, custody exposure, and consuming single-use commit/recovery (`CD-08@v2`, `CR-07@v2`, `CR-08@v3`, `XA-01@v3`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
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

use super::mock::DEFAULT_SCALAR_ALPHA_BYTE;
use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, IdentityScope, IssuanceSecretCommitErrorOverrides,
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretProductReceiptParamsOverrides,
    PAIRING_SCALAR_BYTES, build_issuance_secret_commit_error, build_issuance_secret_product,
    build_issuance_secret_product_constructor_params, build_issuance_secret_product_receipt_params,
};

/// Covers: CD-08@v2, CR-07@v2, CR-08@v3, XA-01@v3, BRANCH-ISSUANCE-SECRET-DECODE-FORM-MISMATCH@v2, BRANCH-ISSUANCE-SECRET-DECODE-WRAPPER-INSPECT-REFUSAL@v2, BRANCH-ISSUANCE-SECRET-DECODE-UNSUPPORTED-VERSION, BRANCH-ISSUANCE-SECRET-DECODE-CODEC-REFUSAL@v2, BRANCH-ISSUANCE-SECRET-DECODE-WIRE-OR-DIGEST-REFUSAL@v2, BRANCH-ISSUANCE-SECRET-DECODE-ZERO-COMPONENT@v2, BRANCH-ISSUANCE-SECRET-DECODE-VALID@v2, BRANCH-ISSUANCE-SECRET-EXPOSE-FOR-CUSTODY-ADMITTED@v2, BRANCH-ISSUANCE-SECRET-COMMIT-REFUSED@v2, BRANCH-ISSUANCE-SECRET-COMMIT-SUCCESS@v2, BRANCH-ISSUANCE-SECRET-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: IssuanceSecretProduct::decode_receipt validates accepted_form, SingleUseWrapper scope/material kind, leading V1 encoding-version tag, EVM ABI framing, wire header, non-zero digest, and non-zero secret material without consuming self, admits expose_for_custody, and recovers unconsumed self on refused commit before consuming once on admitted commit.
/// Arrange: valid Asset and Entitlement IssuanceSecretProduct instances alongside raw products carrying wrong SingleUseWrapper scope/kind, unsupported version byte 2_u8, V1-prefixed truncated wire bytes, unknown/mismatched header wire codes, zero digest, and zero scalar.
/// Act: invoke decode_receipt across all refusal and valid forms, call expose_for_custody, attempt HolderAssistedGrantEmission commit on Entitlement, inspect reason() and recover via into_unconsumed(), and commit under DurableStoreCustody.
/// Assert: every decode refusal returns its exact CredentialFormsError without consuming self, all seven valid forms round-trip, expose_for_custody borrows the exact 161-byte V1-prefixed canonical encoding slice, refused commit equals the whole expected IssuanceSecretCommitError before into_unconsumed() recovers the intact IssuanceSecretProduct, and DurableStoreCustody commit equals the whole expected SingleUseCommitReceipt.
#[test]
fn issuance_secret_decode_receipt_custody_and_single_use_commit_recovery_enforce_invariants() {
    // Arrange
    let form = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset;
    let ent_form = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement;
    let schema = form.schema().expect("BonehBoyen issuance secret schema");
    let valid_asset =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let valid_ent =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });
    let expected_ent =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });

    let matching_receipt =
        build_issuance_secret_product_receipt_params(IssuanceSecretProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let mismatch_receipt =
        build_issuance_secret_product_receipt_params(IssuanceSecretProductReceiptParamsOverrides {
            accepted_form: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        });

    let canonical_bytes = valid_asset.encoding.expose_secret_bytes().to_vec();
    let canonical_len = canonical_bytes.len();
    let wrong_secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: canonical_len,
    };
    let wrong_wrapper_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: wrong_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_secret_form),
                    secret_bytes: Some(canonical_bytes),
                },
            ))),
        }),
    };
    let bad_version_secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 2,
    };
    let bad_version_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: bad_version_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(bad_version_secret_form),
                    secret_bytes: Some(vec![2_u8, 0xFF_u8]),
                },
            ))),
        }),
    };
    let truncated_bytes = prepend_v1_tag(vec![0_u8; EVM_ABI_WORD_BYTES]);
    let truncated_secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: truncated_bytes.len(),
    };
    let truncated_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: truncated_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(truncated_secret_form),
                    secret_bytes: Some(truncated_bytes),
                },
            ))),
        }),
    };
    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let alpha_bytes = [DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES];
    let expected_custody_bytes = encode_versioned_raw_evm_frame(
        &schema,
        vec![
            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
            FieldValue::Bytes64(digest_bytes),
            FieldValue::Bytes32(alpha_bytes),
        ],
    );
    let framed_secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
    };
    let asset_framed_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: framed_secret_form,
    };
    let unknown_cf_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_secret_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(0),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32(alpha_bytes),
                        ],
                    )),
                },
            ))),
        }),
    };
    let mismatch_scope_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_secret_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Entitlement.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32(alpha_bytes),
                        ],
                    )),
                },
            ))),
        }),
    };
    let zero_digest_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_secret_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            FieldValue::Bytes32(alpha_bytes),
                        ],
                    )),
                },
            ))),
        }),
    };
    let zero_alpha_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_secret_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                        ],
                    )),
                },
            ))),
        }),
    };

    // Act
    let mismatch_err = valid_asset.decode_receipt(mismatch_receipt);
    let wrapper_err = wrong_wrapper_product.decode_receipt(matching_receipt);
    let bad_ver_err = bad_version_product.decode_receipt(matching_receipt);
    let truncated_err = truncated_product.decode_receipt(matching_receipt);
    let unknown_cf_err = unknown_cf_product.decode_receipt(matching_receipt);
    let mismatch_scope_err = mismatch_scope_product.decode_receipt(matching_receipt);
    let zero_digest_err = zero_digest_product.decode_receipt(matching_receipt);
    let zero_alpha_err = zero_alpha_product.decode_receipt(matching_receipt);

    let custody_bytes = valid_asset
        .expose_for_custody()
        .expect("CustodyProtected IssuanceSecret admits custody")
        .to_vec();
    let refused_commit = valid_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Entitlement refuses holder-assisted grant commit");
    let expected_refused_commit =
        build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::EntitlementScope,
                },
            )),
            unconsumed: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    assert_eq!(refused_commit, expected_refused_commit);
    assert_eq!(
        refused_commit.reason(),
        &CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }
        )
    );
    let recovered_ent = refused_commit.into_unconsumed();
    assert_eq!(recovered_ent, expected_ent);
    let committed_receipt = recovered_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect("recovered IssuanceSecretProduct commits under DurableStoreCustody");

    let round_trips = IssuanceSecretFormDescriptor::ALL.map(|variant| {
        let params = build_issuance_secret_product_constructor_params(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(variant),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let encoded = IssuanceSecretProduct::try_new(params).expect("valid encode");
        let decoded = encoded.decode_receipt(build_issuance_secret_product_receipt_params(
            IssuanceSecretProductReceiptParamsOverrides {
                accepted_form: Some(variant),
            },
        ));
        (expected_view, decoded)
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::IssuanceSecretFormMismatch {
            expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            actual_form: form,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: canonical_len,
                    },
                },
                actual_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: canonical_len,
                    },
                },
            }
        ))
    );
    assert_eq!(
        bad_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 2 })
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
        unknown_cf_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::CredentialForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        mismatch_scope_err,
        Err(CredentialFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(CredentialFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        zero_alpha_err,
        Err(CredentialFormsError::ZeroIssuanceSecretComponent)
    );
    assert_eq!(
        custody_bytes.len(),
        BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES
    );
    assert_eq!(custody_bytes, expected_custody_bytes);
    assert_eq!(
        committed_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
                },
            }),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        })
    );
    for (expected_view, decoded) in round_trips {
        assert_eq!(decoded, Ok(expected_view));
    }
} // issuance_secret_decode_receipt_custody_and_single_use_commit_recovery_enforce_invariants
