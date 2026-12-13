//! Per-product round-trip, `CR-07` memory-only custody-class, single-use pre-effect recovery, and sidecar component-extraction conformance verifiers for symmetric piece-group key, wrapped piece-group key, and header-sidecar entry products.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use subtle::ConstantTimeEq;

use super::interface::WrappedPieceGroupKeyFormDescriptor;
use super::interface_error::{
    CapsuleAndKeyFormsConformanceCheck, CapsuleAndKeyFormsConformanceError,
    CapsuleAndKeyFormsConformanceReturn, CapsuleAndKeyFormsConformanceSuccessReturn,
    CapsuleAndKeyFormsProductSample, CapsuleAndKeyFormsRegressionCase,
};
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams, PieceGroupKeyProductReceiptParams,
    SidecarEntryProduct, SidecarEntryProductConstructorParams, SidecarEntryProductReceiptParams,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
    SingleUsePieceGroupKeyProductReceiptParams, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyView,
};
use super::interface_products::CapsuleProductReceiptParams;

pub(super) fn verify_piece_group_key_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: PieceGroupKeyProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CapsuleAndKeyFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                check,
                sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(PieceGroupKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded = match PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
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
                        sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(product),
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
                    sample: CapsuleAndKeyFormsProductSample::PieceGroupKey(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_single_use_piece_group_key_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: SingleUsePieceGroupKeyProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(CapsuleAndKeyFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                check,
                sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded = match SingleUsePieceGroupKeyProduct::try_new(
        SingleUsePieceGroupKeyProductConstructorParams {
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
                        sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product),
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
                    sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product),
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
                        sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(reencoded),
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
                    sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(recovered),
                }),
            },
        );
    }
    let recovered_after_grant = match recovered.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::HolderAssistedGrantEmission,
    }) {
        Err(grant_err) => grant_err.into_unconsumed(),
        Ok(_) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::SingleUseRecoveryViolation {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(reencoded),
                    }),
                },
            );
        }
    };
    if recovered_after_grant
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
                    sample: CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(reencoded),
                }),
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_wrapped_piece_group_key_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: WrappedPieceGroupKeyProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product),
                    }),
                    error,
                },
            );
        }
    };
    let reencoded =
        match WrappedPieceGroupKeyProduct::try_new(WrappedPieceGroupKeyProductConstructorParams {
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
                            sample: CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product),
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
                    sample: CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_sidecar_entry_valid(
    check: CapsuleAndKeyFormsConformanceCheck,
    product: SidecarEntryProduct,
) -> CapsuleAndKeyFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(SidecarEntryProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    }),
                    error,
                },
            );
        }
    };
    let extracted_capsule = match decoded.extract_capsule() {
        Ok(cap) => cap,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    }),
                    error,
                },
            );
        }
    };
    if let Err(error) = extracted_capsule.decode_receipt(CapsuleProductReceiptParams {
        accepted_form: form_descriptor.capsule_form(),
    }) {
        return Err(
            CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                    check,
                    sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                }),
                error,
            },
        );
    }
    let extracted_wrapped = match decoded.extract_wrapped_piece_group_key() {
        Ok(wrapped) => wrapped,
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    }),
                    error,
                },
            );
        }
    };
    let expected_wrapped_form =
        WrappedPieceGroupKeyFormDescriptor::resolve(decoded.wrap_suite, decoded.counter_layout);
    let expected_wrapped_view = WrappedPieceGroupKeyView {
        wrap_suite: decoded.wrap_suite,
        counter_layout: decoded.counter_layout,
        deployment_id: decoded.deployment_id.clone(),
        parameter_set_digest: decoded.parameter_set_digest().clone(),
        group_index: decoded.group_index,
        wrapped_key_bytes: decoded.wrapped_key_bytes,
    };
    match extracted_wrapped.decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
        accepted_form: expected_wrapped_form,
    }) {
        Ok(actual_wrapped_view) if actual_wrapped_view == expected_wrapped_view => {}
        Ok(_) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::NonDeterministicReencode {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    }),
                    first_byte_length: extracted_wrapped.encoding.len(),
                    second_byte_length: extracted_wrapped.encoding.len(),
                },
            );
        }
        Err(error) => {
            return Err(
                CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase {
                        check,
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    }),
                    error,
                },
            );
        }
    }
    let reencoded = match SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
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
                        sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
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
                    sample: CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
}
