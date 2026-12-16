//! Boundary fixtures and per-product round-trip, custody-class, and `CD-08` grant-scope conformance verifiers for `run_credential_forms_conformance`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use super::interface::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    MAX_C12_MP_COSET_PERTURBATION_R_BYTES, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MAX_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use super::interface_products::{
    CredentialProduct, CredentialProductConstructorParams, CredentialProductReceiptParams,
    CredentialView, IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetProductReceiptParams, ParameterSetView,
    SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
    SingleUseCredentialProductReceiptParams,
};
use super::interface_witness_and_error::{
    CredentialFormsConformanceCheck, CredentialFormsConformanceError,
    CredentialFormsConformanceReturn, CredentialFormsConformanceSuccessReturn,
    CredentialFormsProductSample, CredentialFormsRegressionCase, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParams, ReissueWitnessProductReceiptParams, ReissueWitnessView,
};
use super::mock::{
    AlternativeDParameterSetMaterialViewOverrides, C12MpIssuanceSecretMaterialViewOverrides,
    C12MpParameterSetMaterialViewOverrides, DEFAULT_COSET_R_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE,
    DEFAULT_HINT_Z_PUB_BYTE, DEFAULT_MATRIX_A_BYTE, DEFAULT_SYNDROME_U_BYTE,
    DEFAULT_TRAPDOOR_T0_BYTE, IssuanceSecretProductConstructorParamsOverrides,
    ParameterSetProductConstructorParamsOverrides, build_alternative_d_parameter_set_material_view,
    build_c12_mp_issuance_secret_material_view, build_c12_mp_parameter_set_material_view,
    build_issuance_secret_product, build_parameter_set_product, wrap_decrypted_credential_bytes,
    wrap_issuance_secret_bytes, wrap_protocol_witness_bytes,
};
use super::mock_credentials_and_witness::{
    C12MpCredentialMaterialViewOverrides, CredentialProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_c12_mp_credential_material_view,
    build_credential_product, build_single_use_credential_product,
};
use super::mock_witness_and_conformance::{
    C12MpTransferWitnessMaterialViewOverrides, ReissueWitnessProductConstructorParamsOverrides,
    build_c12_mp_transfer_witness_material_view, build_reissue_witness_product,
};

pub(super) fn in_folder_boundary_cases() -> Vec<CredentialFormsRegressionCase> {
    let mut cases = Vec::new();
    for form in ParameterSetFormDescriptor::ALL {
        cases.push(CredentialFormsRegressionCase {
            check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
            sample: CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
                ParameterSetProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    let max_param_material =
        build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
            parameter_set_digest: None,
            matrix_a_bytes: Some(vec![DEFAULT_MATRIX_A_BYTE; MAX_C12_MP_MATRIX_A_BYTES]),
            target_syndrome_u_bytes: Some(vec![
                DEFAULT_SYNDROME_U_BYTE;
                MAX_C12_MP_SYNDROME_U_BYTES
            ]),
            public_hint_z_pub_bytes: Some(vec![
                DEFAULT_HINT_Z_PUB_BYTE;
                MAX_C12_MP_HINT_Z_PUB_BYTES
            ]),
        });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
        sample: CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: Some(ParameterSetView::C12MpCat5Asset(max_param_material.clone())),
            },
        )),
    });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
        sample: CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                view: Some(ParameterSetView::C12MpCat3Asset(max_param_material)),
            },
        )),
    });
    let max_alt_d_param_material = build_alternative_d_parameter_set_material_view(
        AlternativeDParameterSetMaterialViewOverrides {
            matrix_a_bytes: Some(vec![DEFAULT_MATRIX_A_BYTE; MAX_C12_MP_MATRIX_A_BYTES]),
            target_syndrome_u_bytes: Some(vec![
                DEFAULT_SYNDROME_U_BYTE;
                MAX_C12_MP_SYNDROME_U_BYTES
            ]),
            public_hint_z_pub_bytes: Some(vec![
                DEFAULT_HINT_Z_PUB_BYTE;
                MAX_C12_MP_HINT_Z_PUB_BYTES
            ]),
            ..AlternativeDParameterSetMaterialViewOverrides::default()
        },
    );
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
        sample: CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
                view: Some(ParameterSetView::AlternativeDDualEntitlement(
                    max_alt_d_param_material,
                )),
            },
        )),
    });
    for form in IssuanceSecretFormDescriptor::ALL {
        cases.push(CredentialFormsRegressionCase {
            check: CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
            sample: CredentialFormsProductSample::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    let max_issuance_material =
        build_c12_mp_issuance_secret_material_view(C12MpIssuanceSecretMaterialViewOverrides {
            parameter_set_digest: None,
            trapdoor_t0: Some(wrap_issuance_secret_bytes(vec![
                DEFAULT_TRAPDOOR_T0_BYTE;
                MAX_C12_MP_TRAPDOOR_T0_BYTES
            ])),
        });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
        sample: CredentialFormsProductSample::IssuanceSecret(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                view: Some(IssuanceSecretView::C12MpCat5Asset(
                    max_issuance_material.clone(),
                )),
            },
        )),
    });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
        sample: CredentialFormsProductSample::IssuanceSecret(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
                view: Some(IssuanceSecretView::C12MpCat3Asset(max_issuance_material)),
            },
        )),
    });
    for form in CredentialProductFormDescriptor::ALL {
        cases.push(CredentialFormsRegressionCase {
            check: CredentialFormsConformanceCheck::CredentialValidRoundTrip,
            sample: CredentialFormsProductSample::Credential(build_credential_product(
                CredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
        cases.push(CredentialFormsRegressionCase {
            check: CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip,
            sample: CredentialFormsProductSample::SingleUseCredential(
                build_single_use_credential_product(
                    SingleUseCredentialProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    let max_cred_material =
        build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
            parameter_set_digest: None,
            e_rest: Some(wrap_decrypted_credential_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES
            ])),
        });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::CredentialValidRoundTrip,
        sample: CredentialFormsProductSample::Credential(build_credential_product(
            CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                view: Some(CredentialView::C12MpCat5Asset(max_cred_material.clone())),
            },
        )),
    });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::CredentialValidRoundTrip,
        sample: CredentialFormsProductSample::Credential(build_credential_product(
            CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
                view: Some(CredentialView::C12MpCat3Asset(max_cred_material)),
            },
        )),
    });
    for form in ReissueWitnessFormDescriptor::ALL {
        cases.push(CredentialFormsRegressionCase {
            check: CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip,
            sample: CredentialFormsProductSample::ReissueWitness(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    let max_transfer_material =
        build_c12_mp_transfer_witness_material_view(C12MpTransferWitnessMaterialViewOverrides {
            parameter_set_digest: None,
            credential_e_rest: Some(wrap_protocol_witness_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES
            ])),
            coset_perturbation_r: Some(wrap_protocol_witness_bytes(vec![
                DEFAULT_COSET_R_BYTE;
                MAX_C12_MP_COSET_PERTURBATION_R_BYTES
            ])),
        });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip,
        sample: CredentialFormsProductSample::ReissueWitness(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                view: Some(ReissueWitnessView::C12MpCat5AssetTransfer(
                    max_transfer_material.clone(),
                )),
            },
        )),
    });
    cases.push(CredentialFormsRegressionCase {
        check: CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip,
        sample: CredentialFormsProductSample::ReissueWitness(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer),
                view: Some(ReissueWitnessView::C12MpCat3AssetTransfer(
                    max_transfer_material,
                )),
            },
        )),
    });
    cases
}

pub(super) fn verify_parameter_set_valid(
    check: CredentialFormsConformanceCheck,
    product: ParameterSetProduct,
) -> CredentialFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(ParameterSetProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ParameterSet(product),
                }),
                error,
            });
        }
    };
    let reencoded = match ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ParameterSet(product),
                }),
                error,
            });
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(CredentialFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::ParameterSet(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_issuance_secret_valid(
    check: CredentialFormsConformanceCheck,
    product: IssuanceSecretProduct,
) -> CredentialFormsConformanceReturn {
    if product.expose_for_custody().is_err() {
        return Err(CredentialFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::IssuanceSecret(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(IssuanceSecretProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::IssuanceSecret(product),
                }),
                error,
            });
        }
    };
    let reencoded = match IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::IssuanceSecret(product),
                }),
                error,
            });
        }
    };
    if product.encoding.expose_secret_bytes() != reencoded.encoding.expose_secret_bytes() {
        let first_byte_length = product.encoding.expose_secret_bytes().len();
        let second_byte_length = reencoded.encoding.expose_secret_bytes().len();
        return Err(CredentialFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::IssuanceSecret(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_credential_valid(
    check: CredentialFormsConformanceCheck,
    product: CredentialProduct,
) -> CredentialFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CredentialFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::Credential(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(CredentialProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::Credential(product),
                }),
                error,
            });
        }
    };
    let reencoded = match CredentialProduct::try_new(CredentialProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::Credential(product),
                }),
                error,
            });
        }
    };
    if product.encoding.expose_secret_bytes() != reencoded.encoding.expose_secret_bytes() {
        let first_byte_length = product.encoding.expose_secret_bytes().len();
        let second_byte_length = reencoded.encoding.expose_secret_bytes().len();
        return Err(CredentialFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::Credential(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_single_use_credential_valid(
    check: CredentialFormsConformanceCheck,
    product: SingleUseCredentialProduct,
) -> CredentialFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CredentialFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::SingleUseCredential(product),
            }),
        });
    }
    let expects_grant_admitted = product.form_descriptor().identity_scope() == IdentityScope::Asset;
    if product.admit_holder_assisted_grant().is_ok() != expects_grant_admitted {
        return Err(CredentialFormsConformanceError::GrantScopeViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::SingleUseCredential(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(SingleUseCredentialProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::SingleUseCredential(product),
                }),
                error,
            });
        }
    };
    let reencoded =
        match SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
            form_descriptor,
            view: decoded,
        }) {
            Ok(reencoded) => reencoded,
            Err(error) => {
                return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CredentialFormsRegressionCase {
                        check,
                        sample: CredentialFormsProductSample::SingleUseCredential(product),
                    }),
                    error,
                });
            }
        };
    if product.encoding.expose_secret_bytes() != reencoded.encoding.expose_secret_bytes() {
        let first_byte_length = product.encoding.expose_secret_bytes().len();
        let second_byte_length = reencoded.encoding.expose_secret_bytes().len();
        return Err(CredentialFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::SingleUseCredential(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_reissue_witness_valid(
    check: CredentialFormsConformanceCheck,
    product: ReissueWitnessProduct,
) -> CredentialFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CredentialFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::ReissueWitness(product),
            }),
        });
    }
    let expects_grant_admitted = product.form_descriptor().identity_scope() == IdentityScope::Asset;
    if product.admit_holder_assisted_grant().is_ok() != expects_grant_admitted {
        return Err(CredentialFormsConformanceError::GrantScopeViolation {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::ReissueWitness(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(ReissueWitnessProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ReissueWitness(product),
                }),
                error,
            });
        }
    };
    let reencoded = match ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ReissueWitness(product),
                }),
                error,
            });
        }
    };
    if product.encoding.expose_secret_bytes() != reencoded.encoding.expose_secret_bytes() {
        let first_byte_length = product.encoding.expose_secret_bytes().len();
        let second_byte_length = reencoded.encoding.expose_secret_bytes().len();
        return Err(CredentialFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::ReissueWitness(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 })
}
