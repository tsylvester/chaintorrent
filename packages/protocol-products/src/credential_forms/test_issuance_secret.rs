//! Unit tests for `IssuanceSecretProduct` form encoder, borrow-decoding receipt decoder, custody exposure, and consuming single-use commit/recovery (`CD-08`, `CR-07`, `CR-08`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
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
    DEFAULT_SCALAR_ALPHA_BYTE, DEFAULT_TRAPDOOR_T0_BYTE, wrap_issuance_secret_bytes,
};
use super::mock_malformed::{encode_raw_evm_frame, wrap_raw_single_use_bytes};
use super::{
    AlternativeDIssuanceSecretMaterialViewOverrides, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
    BonehBoyenIssuanceSecretMaterialViewOverrides, C12MpIssuanceSecretMaterialViewOverrides,
    CredentialForm, CredentialFormsDomain, CredentialFormsError, IdentityScope,
    IssuanceSecretCommitErrorOverrides, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretProductReceiptParamsOverrides,
    IssuanceSecretView, MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES,
    PAIRING_SCALAR_BYTES, build_alternative_d_issuance_secret_material_view,
    build_boneh_boyen_issuance_secret_material_view, build_c12_mp_issuance_secret_material_view,
    build_issuance_secret_commit_error, build_issuance_secret_product,
    build_issuance_secret_product_constructor_params, build_issuance_secret_product_receipt_params,
};

/// Covers: CR-07, CR-08, XA-01, BRANCH-ISSUANCE-SECRET-ENCODE-FORM-MISMATCH, BRANCH-ISSUANCE-SECRET-ENCODE-MATERIAL-KIND-MISMATCH, BRANCH-ISSUANCE-SECRET-ENCODE-LENGTH-OUT-OF-BOUNDS, BRANCH-ISSUANCE-SECRET-ENCODE-ZERO-COMPONENT, BRANCH-ISSUANCE-SECRET-ENCODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: IssuanceSecretProduct::try_new refuses form mismatches, non-IssuanceSecret material kinds, out-of-bounds trapdoor/scalar byte widths, and all-zero trapdoors/scalars, and wraps valid frames in scoped SingleUseWrapper custody.
/// Arrange: form-mismatched params, ProtocolWitness-wrapped trapdoor/scalar params, under-min/over-max trapdoor and 31-byte scalar params, all-zero trapdoor and scalar params, and valid views across all six IssuanceSecretFormDescriptor variants.
/// Act: invoke IssuanceSecretProduct::try_new across every refusal and valid input and inspect form_descriptor().
/// Assert: each invalid input fails with its exact typed CredentialFormsError variant and all six valid forms succeed with matching form_descriptor().
#[test]
fn issuance_secret_try_new_enforces_form_material_kind_bounds_and_nonzero_secrets() {
    // Arrange
    let mismatch_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpAsset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
                ),
            )),
        },
    );
    let wrong_kind_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES]),
    });
    let wrong_kind_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(wrong_kind_alpha),
                        ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpAsset),
            view: Some(IssuanceSecretView::C12MpAsset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(wrap_issuance_secret_bytes(vec![
                            DEFAULT_TRAPDOOR_T0_BYTE;
                            MIN_C12_MP_TRAPDOOR_T0_BYTES
                                - 1
                        ])),
                        ..C12MpIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpAsset),
            view: Some(IssuanceSecretView::C12MpAsset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(wrap_issuance_secret_bytes(vec![
                            DEFAULT_TRAPDOOR_T0_BYTE;
                            MAX_C12_MP_TRAPDOOR_T0_BYTES
                                + 1
                        ])),
                        ..C12MpIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_scalar_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::AlternativeDDualEntitlement),
            view: Some(IssuanceSecretView::AlternativeDDualEntitlement(
                build_alternative_d_issuance_secret_material_view(
                    AlternativeDIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(wrap_issuance_secret_bytes(vec![
                            DEFAULT_SCALAR_ALPHA_BYTE;
                            PAIRING_SCALAR_BYTES - 1
                        ])),
                        ..AlternativeDIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpAsset),
            view: Some(IssuanceSecretView::C12MpAsset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(wrap_issuance_secret_bytes(vec![
                            0_u8;
                            MIN_C12_MP_TRAPDOOR_T0_BYTES
                        ])),
                        ..C12MpIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_scalar_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            view: Some(IssuanceSecretView::BonehBoyenBn254Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(wrap_issuance_secret_bytes(vec![
                            0_u8;
                            PAIRING_SCALAR_BYTES
                        ])),
                        ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_err = IssuanceSecretProduct::try_new(mismatch_params);
    let wrong_kind_err = IssuanceSecretProduct::try_new(wrong_kind_params);
    let short_trapdoor_err = IssuanceSecretProduct::try_new(short_trapdoor_params);
    let long_trapdoor_err = IssuanceSecretProduct::try_new(long_trapdoor_params);
    let short_scalar_err = IssuanceSecretProduct::try_new(short_scalar_params);
    let zero_trapdoor_err = IssuanceSecretProduct::try_new(zero_trapdoor_params);
    let zero_scalar_err = IssuanceSecretProduct::try_new(zero_scalar_params);
    let valid_outcomes = IssuanceSecretFormDescriptor::ALL.map(|form| {
        (
            form,
            IssuanceSecretProduct::try_new(build_issuance_secret_product_constructor_params(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        )
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::IssuanceSecretFormMismatch {
            expected_form: IssuanceSecretFormDescriptor::C12MpAsset,
            actual_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CredentialFormsError::IssuanceSecretMaterialMismatch {
            expected_kind: SecretMaterialKind::IssuanceSecret,
            actual_kind: SecretMaterialKind::ProtocolWitness,
        })
    );
    assert_eq!(
        short_trapdoor_err,
        Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
            max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
            actual_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES - 1,
        })
    );
    assert_eq!(
        long_trapdoor_err,
        Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
            max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
            actual_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES + 1,
        })
    );
    assert_eq!(
        short_scalar_err,
        Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: PAIRING_SCALAR_BYTES - 1,
        })
    );
    assert_eq!(
        zero_trapdoor_err,
        Err(CredentialFormsError::ZeroIssuanceSecretComponent)
    );
    assert_eq!(
        zero_scalar_err,
        Err(CredentialFormsError::ZeroIssuanceSecretComponent)
    );
    for (expected_form, outcome) in valid_outcomes {
        let product = outcome.expect("valid IssuanceSecretProduct encodes");
        assert_eq!(product.form_descriptor(), expected_form);
    }
} // issuance_secret_try_new_enforces_form_material_kind_bounds_and_nonzero_secrets

/// Covers: CD-08, CR-07, CR-08, XA-01, BRANCH-ISSUANCE-SECRET-DECODE-FORM-MISMATCH, BRANCH-ISSUANCE-SECRET-DECODE-WRAPPER-INSPECT-REFUSAL, BRANCH-ISSUANCE-SECRET-DECODE-CODEC-REFUSAL, BRANCH-ISSUANCE-SECRET-DECODE-WIRE-OR-DIGEST-REFUSAL, BRANCH-ISSUANCE-SECRET-DECODE-ZERO-COMPONENT, BRANCH-ISSUANCE-SECRET-DECODE-VALID, BRANCH-ISSUANCE-SECRET-EXPOSE-FOR-CUSTODY-ADMITTED, BRANCH-ISSUANCE-SECRET-COMMIT-REFUSED, BRANCH-ISSUANCE-SECRET-COMMIT-SUCCESS, BRANCH-ISSUANCE-SECRET-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: IssuanceSecretProduct::decode_receipt validates accepted_form, SingleUseWrapper scope/material kind, EVM ABI framing, wire header, non-zero digest, and non-zero secret material without consuming self, admits expose_for_custody, and recovers unconsumed self on refused commit before consuming once on admitted commit.
/// Arrange: valid AssetScope and EntitlementScope IssuanceSecretProduct instances alongside raw products carrying wrong SingleUseWrapper scope/kind, truncated wire bytes, unknown/mismatched header wire codes, zero digest, and zero scalar.
/// Act: invoke decode_receipt across all refusal and valid forms, call expose_for_custody, attempt HolderAssistedGrantEmission commit on EntitlementScope, recover via into_unconsumed(), and commit under DurableStoreCustody.
/// Assert: every decode refusal returns its exact CredentialFormsError without consuming self, all six valid forms round-trip, expose_for_custody borrows the exact canonical encoding byte slice, refused commit equals the whole expected IssuanceSecretCommitError before into_unconsumed() recovers the intact IssuanceSecretProduct, and DurableStoreCustody commit equals the whole expected SingleUseCommitReceipt.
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
            accepted_form: Some(IssuanceSecretFormDescriptor::C12MpAsset),
        });

    let canonical_len = valid_asset.encoding.expose_secret_bytes().len();
    let wrong_wrapper_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::Unscoped,
            SecretMaterialKind::ProtocolWitness,
            valid_asset.encoding.expose_secret_bytes().to_vec(),
        ),
    };
    let truncated_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::IssuanceSecret,
            vec![0_u8; EVM_ABI_WORD_BYTES],
        ),
    };
    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let alpha_bytes = [DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES];
    let expected_custody_bytes = encode_raw_evm_frame(
        &schema,
        vec![
            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
            FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
            FieldValue::Bytes64(digest_bytes),
            FieldValue::Bytes32(alpha_bytes),
        ],
    );
    let unknown_cf_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::IssuanceSecret,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(0),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(alpha_bytes),
                ],
            ),
        ),
    };
    let mismatch_scope_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::IssuanceSecret,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::EntitlementScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(alpha_bytes),
                ],
            ),
        ),
    };
    let zero_digest_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::IssuanceSecret,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    FieldValue::Bytes32(alpha_bytes),
                ],
            ),
        ),
    };
    let zero_alpha_product = IssuanceSecretProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::IssuanceSecret,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };

    // Act
    let mismatch_err = valid_asset.decode_receipt(mismatch_receipt);
    let wrapper_err = wrong_wrapper_product.decode_receipt(matching_receipt);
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
        .expect_err("EntitlementScope refuses holder-assisted grant commit");
    let refused_commit_matches = refused_commit
        == build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }),
            unconsumed: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    let recovered_ent = refused_commit.into_unconsumed();
    let recovered_matches = recovered_ent == expected_ent;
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
            expected_form: IssuanceSecretFormDescriptor::C12MpAsset,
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
            expected_scope: IdentityScope::AssetScope,
            actual_scope: IdentityScope::EntitlementScope,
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
    assert_eq!(custody_bytes, expected_custody_bytes);
    assert!(refused_commit_matches);
    assert!(recovered_matches);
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
