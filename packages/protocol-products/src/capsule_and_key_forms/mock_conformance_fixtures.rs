//! Boundary fixtures and capsule/encapsulated-key round-trip, `CR-07` memory-only custody-class, and single-use pre-effect recovery conformance verifiers for `run_capsule_and_key_forms_conformance`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use subtle::ConstantTimeEq;

use crate::credential_forms::IdentityScope;
use crate::piece_geometry::{
    GroupIndexConstructorParamsOverrides, MAX_GROUP_INDEX, build_group_index,
};

use super::interface::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, MAX_C12_MP_CAPSULE_C_A_BYTES,
    MAX_C12_MP_CAPSULE_C_U_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_error::{
    CapsuleAndKeyFormsConformanceCheck, CapsuleAndKeyFormsConformanceError,
    CapsuleAndKeyFormsConformanceReturn, CapsuleAndKeyFormsConformanceSuccessReturn,
    CapsuleAndKeyFormsProductSample, CapsuleAndKeyFormsRegressionCase,
};
use super::interface_products::{
    CapsuleProduct, CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsuleView,
    EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams,
    EncapsulatedKeyProductReceiptParams, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams, SingleUseEncapsulatedKeyProductReceiptParams,
};
use super::mock::{
    C12MpCapsuleMaterialViewOverrides, CapsuleProductConstructorParamsOverrides,
    DEFAULT_C12_C_A_BYTE, DEFAULT_C12_C_U_BYTE, EncapsulatedKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides, build_c12_mp_capsule_material_view,
    build_capsule_product, build_encapsulated_key_product,
    build_single_use_encapsulated_key_product,
};
use super::mock_keys_and_sidecar::{
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyViewOverrides,
    SidecarEntryProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_product,
    build_piece_group_key_view, build_sidecar_entry_product,
    build_single_use_piece_group_key_product, build_wrapped_piece_group_key_product,
};

pub(super) fn in_folder_boundary_cases() -> Vec<CapsuleAndKeyFormsRegressionCase> {
    let mut cases = Vec::new();
    for form in CapsuleFormDescriptor::ALL {
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::Capsule(build_capsule_product(
                CapsuleProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    cases.push(CapsuleAndKeyFormsRegressionCase {
        check: CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip,
        sample: CapsuleAndKeyFormsProductSample::Capsule(build_capsule_product(
            CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(CapsuleFormDescriptor::C12MpAsset),
                view: Some(CapsuleView::C12MpAsset(build_c12_mp_capsule_material_view(
                    C12MpCapsuleMaterialViewOverrides {
                        parameter_set_digest: None,
                        c_a_bytes: Some(vec![DEFAULT_C12_C_A_BYTE; MAX_C12_MP_CAPSULE_C_A_BYTES]),
                        c_u_bytes: Some(vec![DEFAULT_C12_C_U_BYTE; MAX_C12_MP_CAPSULE_C_U_BYTES]),
                    },
                ))),
            },
        )),
    });
    for form in EncapsulatedKeyFormDescriptor::ALL {
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::EncapsulatedKey(
                build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                }),
            ),
        });
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    for form in PieceGroupKeyFormDescriptor::ALL {
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(build_piece_group_key_product(
                PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::SingleUsePieceGroupKeyValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    cases.push(CapsuleAndKeyFormsRegressionCase {
        check: CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyValidRoundTrip,
        sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(build_piece_group_key_product(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                        index: Some(MAX_GROUP_INDEX),
                    })),
                    ..PieceGroupKeyViewOverrides::default()
                })),
            },
        )),
    });
    for form in WrappedPieceGroupKeyFormDescriptor::ALL {
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::WrappedPieceGroupKeyValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(
                build_wrapped_piece_group_key_product(
                    WrappedPieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    for form in SidecarEntryFormDescriptor::ALL {
        cases.push(CapsuleAndKeyFormsRegressionCase {
            check: CapsuleAndKeyFormsConformanceCheck::SidecarEntryValidRoundTrip,
            sample: CapsuleAndKeyFormsProductSample::SidecarEntry(build_sidecar_entry_product(
                SidecarEntryProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    cases
}

pub(super) fn verify_capsule_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: CapsuleProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(CapsuleProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::Capsule(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded = match CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::Capsule(product),
                    }),
                    error,
                },
            );
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(
            CapsuleAndKeyFormsConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::Capsule(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_encapsulated_key_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: EncapsulatedKeyProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CapsuleAndKeyFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                check,
                sample: CapsuleAndKeyFormsProductSample::EncapsulatedKey(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(EncapsulatedKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::EncapsulatedKey(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded = match EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::EncapsulatedKey(product),
                    }),
                    error,
                },
            );
        }
    };
    if !bool::from(product.ct_eq(&reencoded)) {
        let first_byte_length = product.encoding.form_descriptor().declared_byte_length();
        let second_byte_length = reencoded.encoding.form_descriptor().declared_byte_length();
        return Err(
            CapsuleAndKeyFormsConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::EncapsulatedKey(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_single_use_encapsulated_key_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: SingleUseEncapsulatedKeyProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CapsuleAndKeyFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                check,
                sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded = match SingleUseEncapsulatedKeyProduct::try_new(
        SingleUseEncapsulatedKeyProductConstructorParams {
            form_descriptor,
            view: decoded,
        },
    ) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product),
                    }),
                    error,
                },
            );
        }
    };
    if !bool::from(product.ct_eq(&reencoded)) {
        let first_byte_length = product.encoding.form_descriptor().declared_byte_length();
        let second_byte_length = reencoded.encoding.form_descriptor().declared_byte_length();
        return Err(
            CapsuleAndKeyFormsConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    let recovered = match product.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    }) {
        Err(commit_err) => commit_err.into_unconsumed(),
        Ok(_) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::SingleUseRecoveryViolation {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(
                            reencoded,
                        ),
                    }),
                },
            );
        }
    };
    if !bool::from(recovered.ct_eq(&reencoded)) {
        return Err(
            CapsuleAndKeyFormsConformanceError::SingleUseRecoveryViolation {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(recovered),
                }),
            },
        );
    }
    let ready_to_commit = match form_descriptor.identity_scope() {
        IdentityScope::AssetScope => recovered,
        IdentityScope::EntitlementScope => match recovered.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        }) {
            Err(grant_err) => grant_err.into_unconsumed(),
            Ok(_) => {
                return Err(
                    CapsuleAndKeyFormsConformanceError::SingleUseRecoveryViolation {
                        check,
                        minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                            check,
                            sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(
                                reencoded,
                            ),
                        }),
                    },
                );
            }
        },
    };
    if ready_to_commit
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .is_err()
    {
        return Err(
            CapsuleAndKeyFormsConformanceError::SingleUseRecoveryViolation {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(reencoded),
                }),
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}
