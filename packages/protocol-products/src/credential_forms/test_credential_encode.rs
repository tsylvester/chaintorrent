//! Unit tests for `CredentialProduct` and `SingleUseCredentialProduct` form encoders (`CR-07@v2`, `CR-08@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE,
    canonical_eip2537_g1_bytes,
};
use super::{
    AlternativeDCredentialMaterialViewOverrides, BLS12_381_EIP2537_G1_BYTES,
    BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BonehBoyenBls12_381CredentialMaterialViewOverrides,
    BonehBoyenBn254CredentialMaterialViewOverrides, C12MpCredentialMaterialViewOverrides,
    CredentialFormsError, CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, CredentialView, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_alternative_d_credential_material_view,
    build_boneh_boyen_bls12_381_credential_material_view,
    build_boneh_boyen_bn254_credential_material_view, build_c12_mp_credential_material_view,
    build_credential_product_constructor_params,
    build_single_use_credential_product_constructor_params,
};

/// Covers: CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-CREDENTIAL-ENCODE-FORM-MISMATCH@v2, BRANCH-CREDENTIAL-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-CREDENTIAL-ENCODE-LENGTH-OUT-OF-BOUNDS@v2, BRANCH-CREDENTIAL-ENCODE-ZERO-COMPONENT@v2, BRANCH-CREDENTIAL-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-CREDENTIAL-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: CredentialProduct::try_new and SingleUseCredentialProduct::try_new refuse form mismatches, non-DecryptedCredential material kinds, out-of-bounds e_rest/point widths, all-zero credential components, and non-canonical EIP-2537 BLS12-381 padding, and encode all seven valid credential forms with V1 prefix.
/// Arrange: form-mismatched params, IssuanceSecret-wrapped credential point params, under-min/over-max e_rest and wrong-width BN254/BLS12-381 point params, all-zero point params, dirty EIP-2537 point_a_g1 params, and valid views across all seven forms.
/// Act: invoke CredentialProduct::try_new and SingleUseCredentialProduct::try_new across every refusal and valid input.
/// Assert: each invalid input returns its exact typed CredentialFormsError variant and all seven valid forms succeed on both CredentialProduct and SingleUseCredentialProduct with matching form_descriptor().
#[test]
fn credential_and_single_use_credential_try_new_enforce_material_bounds_nonzero_and_padding() {
    // Arrange
    let mismatch_cred =
        build_credential_product_constructor_params(CredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: Some(CredentialView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides::default(),
                ),
            )),
        });
    let wrong_kind_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: BN254_EIP196_G1_BYTES,
        }),
        secret_bytes: Some(vec![0x71_u8; BN254_EIP196_G1_BYTES]),
    });
    let wrong_kind_su = build_single_use_credential_product_constructor_params(
        SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: Some(CredentialView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides {
                        point_a_g1: Some(wrong_kind_wrapper),
                        ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_erest_len = MIN_C12_MP_CREDENTIAL_E_REST_BYTES - 1;
    let short_erest_cred =
        build_credential_product_constructor_params(CredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
            view: Some(CredentialView::C12MpCat3Asset(
                build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
                    e_rest: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: short_erest_len,
                            }),
                            secret_bytes: Some(vec![
                                DEFAULT_CREDENTIAL_E_REST_BYTE;
                                short_erest_len
                            ]),
                        },
                    )),
                    ..C12MpCredentialMaterialViewOverrides::default()
                }),
            )),
        });
    let long_erest_len = MAX_C12_MP_CREDENTIAL_E_REST_BYTES + 1;
    let long_erest_su = build_single_use_credential_product_constructor_params(
        SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
            view: Some(CredentialView::C12MpCat5Asset(
                build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
                    e_rest: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: long_erest_len,
                            }),
                            secret_bytes: Some(vec![
                                DEFAULT_CREDENTIAL_E_REST_BYTE;
                                long_erest_len
                            ]),
                        },
                    )),
                    ..C12MpCredentialMaterialViewOverrides::default()
                }),
            )),
        },
    );
    let short_g2_len = BLS12_381_EIP2537_G2_BYTES - 1;
    let wrong_bls_g2_cred =
        build_credential_product_constructor_params(CredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(CredentialView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_credential_material_view(
                    BonehBoyenBls12_381CredentialMaterialViewOverrides {
                        point_b_g2: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                    declared_byte_length: short_g2_len,
                                }),
                                secret_bytes: Some(vec![DEFAULT_BLS_G2_BYTE; short_g2_len]),
                            },
                        )),
                        ..BonehBoyenBls12_381CredentialMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_point_cred =
        build_credential_product_constructor_params(CredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
            view: Some(CredentialView::BonehBoyenBn254Entitlement(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides {
                        point_a_g1: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                    declared_byte_length: BN254_EIP196_G1_BYTES,
                                }),
                                secret_bytes: Some(vec![0_u8; BN254_EIP196_G1_BYTES]),
                            },
                        )),
                        ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let mut dirty_bls_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE);
    dirty_bls_g1[7] = 0x11;
    let dirty_pad_alt_d = build_single_use_credential_product_constructor_params(
        SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::AlternativeDDualEntitlement),
            view: Some(CredentialView::AlternativeDDualEntitlement(
                build_alternative_d_credential_material_view(
                    AlternativeDCredentialMaterialViewOverrides {
                        point_a_g1: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                    declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
                                }),
                                secret_bytes: Some(dirty_bls_g1.to_vec()),
                            },
                        )),
                        ..AlternativeDCredentialMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_err = CredentialProduct::try_new(mismatch_cred);
    let wrong_kind_err = SingleUseCredentialProduct::try_new(wrong_kind_su);
    let short_erest_err = CredentialProduct::try_new(short_erest_cred);
    let long_erest_err = SingleUseCredentialProduct::try_new(long_erest_su);
    let wrong_bls_g2_err = CredentialProduct::try_new(wrong_bls_g2_cred);
    let zero_point_err = CredentialProduct::try_new(zero_point_cred);
    let dirty_pad_err = SingleUseCredentialProduct::try_new(dirty_pad_alt_d);

    let valid_cred_pairs = CredentialProductFormDescriptor::ALL.map(|form| {
        let cred = CredentialProduct::try_new(build_credential_product_constructor_params(
            CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        ));
        let su = SingleUseCredentialProduct::try_new(
            build_single_use_credential_product_constructor_params(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ),
        );
        (form, cred, su)
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::CredentialProductFormMismatch {
            expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CredentialFormsError::CredentialMaterialMismatch {
            expected_kind: SecretMaterialKind::DecryptedCredential,
            actual_kind: SecretMaterialKind::IssuanceSecret,
        })
    );
    assert_eq!(
        short_erest_err,
        Err(CredentialFormsError::CredentialByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            actual_bytes: short_erest_len,
        })
    );
    assert_eq!(
        long_erest_err,
        Err(CredentialFormsError::CredentialByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            actual_bytes: long_erest_len,
        })
    );
    assert_eq!(
        wrong_bls_g2_err,
        Err(CredentialFormsError::CredentialByteLengthOutOfBounds {
            min_bytes: BLS12_381_EIP2537_G2_BYTES,
            max_bytes: BLS12_381_EIP2537_G2_BYTES,
            actual_bytes: short_g2_len,
        })
    );
    assert_eq!(
        zero_point_err,
        Err(CredentialFormsError::ZeroCredentialComponent)
    );
    assert_eq!(
        dirty_pad_err,
        Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    for (expected_form, cred, su) in valid_cred_pairs {
        assert_eq!(cred.expect("valid cred").form_descriptor(), expected_form);
        assert_eq!(
            su.expect("valid single-use cred").form_descriptor(),
            expected_form
        );
    }
} // credential_and_single_use_credential_try_new_enforce_material_bounds_nonzero_and_padding
