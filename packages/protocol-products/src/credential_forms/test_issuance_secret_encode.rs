//! Unit tests for `IssuanceSecretProduct` form encoder (`try_new`) and descriptor reader (`form_descriptor`) (`CR-07@v2`, `CR-08@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::mock::{DEFAULT_SCALAR_ALPHA_BYTE, DEFAULT_TRAPDOOR_T0_BYTE};
use super::{
    AlternativeDIssuanceSecretMaterialViewOverrides, BonehBoyenIssuanceSecretMaterialViewOverrides,
    C12MpIssuanceSecretMaterialViewOverrides, CredentialFormsError, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView,
    MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
    build_alternative_d_issuance_secret_material_view,
    build_boneh_boyen_issuance_secret_material_view, build_c12_mp_issuance_secret_material_view,
    build_issuance_secret_product_constructor_params,
};

/// Covers: CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-ISSUANCE-SECRET-ENCODE-FORM-MISMATCH@v2, BRANCH-ISSUANCE-SECRET-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-ISSUANCE-SECRET-ENCODE-LENGTH-OUT-OF-BOUNDS@v2, BRANCH-ISSUANCE-SECRET-ENCODE-ZERO-COMPONENT@v2, BRANCH-ISSUANCE-SECRET-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: IssuanceSecretProduct::try_new refuses form mismatches, non-IssuanceSecret material kinds, out-of-bounds trapdoor/scalar byte widths, and all-zero trapdoors/scalars, and wraps all seven valid forms in V1-prefixed scoped SingleUseWrapper custody.
/// Arrange: form-mismatched params, ProtocolWitness-wrapped scalar params, under-min/over-max trapdoor and 31-byte scalar params, all-zero trapdoor and scalar params, and valid views across all seven IssuanceSecretFormDescriptor variants.
/// Act: invoke IssuanceSecretProduct::try_new across every refusal and valid input and inspect form_descriptor().
/// Assert: each invalid input fails with its exact typed CredentialFormsError variant and all seven valid forms succeed with matching form_descriptor().
#[test]
fn issuance_secret_try_new_enforces_form_material_kind_bounds_and_nonzero_secrets() {
    // Arrange
    let mismatch_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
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
    let short_len = MIN_C12_MP_TRAPDOOR_T0_BYTES - 1;
    let short_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
            view: Some(IssuanceSecretView::C12MpCat3Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: short_len,
                                }),
                                secret_bytes: Some(vec![DEFAULT_TRAPDOOR_T0_BYTE; short_len]),
                            },
                        )),
                        ..C12MpIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_len = MAX_C12_MP_TRAPDOOR_T0_BYTES + 1;
    let long_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: long_len,
                                }),
                                secret_bytes: Some(vec![DEFAULT_TRAPDOOR_T0_BYTE; long_len]),
                            },
                        )),
                        ..C12MpIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_scalar_len = PAIRING_SCALAR_BYTES - 1;
    let short_scalar_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::AlternativeDDualEntitlement),
            view: Some(IssuanceSecretView::AlternativeDDualEntitlement(
                build_alternative_d_issuance_secret_material_view(
                    AlternativeDIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: short_scalar_len,
                                }),
                                secret_bytes: Some(vec![
                                    DEFAULT_SCALAR_ALPHA_BYTE;
                                    short_scalar_len
                                ]),
                            },
                        )),
                        ..AlternativeDIssuanceSecretMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_trapdoor_params = build_issuance_secret_product_constructor_params(
        IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: Some(IssuanceSecretView::C12MpCat5Asset(
                build_c12_mp_issuance_secret_material_view(
                    C12MpIssuanceSecretMaterialViewOverrides {
                        trapdoor_t0: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                                }),
                                secret_bytes: Some(vec![0_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
                            },
                        )),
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
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(vec![0_u8; PAIRING_SCALAR_BYTES]),
                            },
                        )),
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
            expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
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
            actual_bytes: short_len,
        })
    );
    assert_eq!(
        long_trapdoor_err,
        Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
            max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
            actual_bytes: long_len,
        })
    );
    assert_eq!(
        short_scalar_err,
        Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: short_scalar_len,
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
