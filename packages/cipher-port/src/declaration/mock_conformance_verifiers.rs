//! Sample round-trip, single-use recovery, window-consistency, and boundary-fixture verifiers for [`super::mock_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use super::interface::{
    CipherCounterWindow, CipherDeclarationConformanceCheck, CipherDeclarationConformanceError,
    CipherDeclarationConformanceReturn, CipherDeclarationConformanceSuccessReturn,
    CipherDeclarationProductSample, CipherDeclarationRegressionCase, CipherIvFormDescriptor,
    CipherIvProduct, CipherIvProductConstructorParams, CipherIvReceiptParams,
    CipherSliceFormDescriptor, CipherSliceProduct, CipherSliceProductConstructorParams,
    CipherSliceReceiptParams, RelatedCipherWindowAndSliceSample, ResolveCipherCounterWindowParams,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
};
use super::mock_products::{
    CipherIvProductConstructorParamsOverrides, CipherSliceProductConstructorParamsOverrides,
    RelatedCipherWindowAndSliceSampleOverrides, SingleUseCipherIvProductConstructorParamsOverrides,
    build_cipher_iv_product, build_cipher_slice_product,
    build_related_cipher_window_and_slice_sample, build_single_use_cipher_iv_product,
};

pub(super) fn mismatch_violation(
    check: CipherDeclarationConformanceCheck,
    sample: CipherDeclarationProductSample,
) -> CipherDeclarationConformanceReturn {
    Err(CipherDeclarationConformanceError::MalformedSampleAccepted {
        check,
        minimized_regression: Box::new(CipherDeclarationRegressionCase { check, sample }),
    })
}

pub(super) fn verify_malformed_outcome(
    check: CipherDeclarationConformanceCheck,
    decode_failed: bool,
    sample: CipherDeclarationProductSample,
) -> CipherDeclarationConformanceReturn {
    if decode_failed {
        Ok(CipherDeclarationConformanceSuccessReturn { cases_verified: 1 })
    } else {
        mismatch_violation(check, sample)
    }
}

pub(super) fn verify_iv_valid(
    check: CipherDeclarationConformanceCheck,
    product: CipherIvProduct,
) -> CipherDeclarationConformanceReturn {
    let accepted_form = product.form_descriptor();
    let view = match product.decode_receipt(CipherIvReceiptParams { accepted_form }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherIv(product),
                }),
                error,
            });
        }
    };
    let reencoded = match CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: accepted_form,
        view,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherIv(product),
                }),
                error,
            });
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(
            CipherDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherIv(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CipherDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_single_use_iv_valid(
    check: CipherDeclarationConformanceCheck,
    product: SingleUseCipherIvProduct,
) -> CipherDeclarationConformanceReturn {
    let accepted_form = product.form_descriptor();
    let view = match product.decode_receipt(CipherIvReceiptParams { accepted_form }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::SingleUseCipherIv(product),
                }),
                error,
            });
        }
    };
    let second =
        match SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
            form_descriptor: accepted_form,
            view: view.clone(),
        }) {
            Ok(second) => second,
            Err(error) => {
                return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(CipherDeclarationRegressionCase {
                        check,
                        sample: CipherDeclarationProductSample::SingleUseCipherIv(product),
                    }),
                    error,
                });
            }
        };
    if product != second {
        let first_byte_length = product.single_use_form_descriptor().declared_byte_length();
        let second_byte_length = second.single_use_form_descriptor().declared_byte_length();
        return Err(
            CipherDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::SingleUseCipherIv(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    let recovered = match product.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::HolderAssistedGrantEmission,
    }) {
        Ok(_) => {
            return Err(
                CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                    check,
                    minimized_regression: Box::new(CipherDeclarationRegressionCase {
                        check,
                        sample: CipherDeclarationProductSample::SingleUseCipherIv(second),
                    }),
                },
            );
        }
        Err(commit_err) => commit_err.into_unconsumed(),
    };
    if recovered != second {
        return Err(
            CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::SingleUseCipherIv(recovered),
                }),
            },
        );
    }
    let expected_iv = match CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: accepted_form,
        view,
    }) {
        Ok(expected_iv) => expected_iv,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::SingleUseCipherIv(recovered),
                }),
                error,
            });
        }
    };
    match recovered.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(outcome) if outcome.cipher_iv == expected_iv => {}
        Ok(_) => {
            return Err(
                CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                    check,
                    minimized_regression: Box::new(CipherDeclarationRegressionCase {
                        check,
                        sample: CipherDeclarationProductSample::SingleUseCipherIv(second),
                    }),
                },
            );
        }
        Err(err) => {
            return Err(
                CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                    check,
                    minimized_regression: Box::new(CipherDeclarationRegressionCase {
                        check,
                        sample: CipherDeclarationProductSample::SingleUseCipherIv(
                            err.into_unconsumed(),
                        ),
                    }),
                },
            );
        }
    }
    match second.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    }) {
        Ok(outcome) if outcome.cipher_iv == expected_iv => {
            Ok(CipherDeclarationConformanceSuccessReturn { cases_verified: 1 })
        }
        Ok(_) => Err(
            CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherIv(expected_iv),
                }),
            },
        ),
        Err(err) => Err(
            CipherDeclarationConformanceError::SingleUseRecoveryViolation {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::SingleUseCipherIv(
                        err.into_unconsumed(),
                    ),
                }),
            },
        ),
    }
}

pub(super) fn verify_slice_valid(
    check: CipherDeclarationConformanceCheck,
    product: CipherSliceProduct,
) -> CipherDeclarationConformanceReturn {
    let accepted_form = product.form_descriptor();
    let view = match product.decode_receipt(CipherSliceReceiptParams { accepted_form }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherSlice(product),
                }),
                error,
            });
        }
    };
    let reencoded = match CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: accepted_form,
        view,
    }) {
        Ok(reencoded) => reencoded,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherSlice(product),
                }),
                error,
            });
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(
            CipherDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::CipherSlice(product),
                }),
                first_byte_length,
                second_byte_length,
            },
        );
    }
    Ok(CipherDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_related_window_and_slice_valid(
    check: CipherDeclarationConformanceCheck,
    sample: Box<RelatedCipherWindowAndSliceSample>,
) -> CipherDeclarationConformanceReturn {
    let view = match sample
        .slice_product
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: sample.slice_form,
        }) {
        Ok(view) => view,
        Err(error) => {
            return Err(CipherDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::RelatedWindowAndSlice(sample),
                }),
                error,
            });
        }
    };
    if let Err(error) = view.validate_against_window(&sample.window) {
        return Err(
            CipherDeclarationConformanceError::WindowConsistencyViolation {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::RelatedWindowAndSlice(sample),
                }),
                error,
            },
        );
    }
    let reresolved = match CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &sample.geometry,
        initialization_vector: sample.initialization_vector,
        group_index: sample.window.group_index(),
        group_byte_offset: sample.window.group_byte_offset(),
        slice_byte_length: sample.window.slice_byte_length(),
    }) {
        Ok(window) => window,
        Err(error) => {
            return Err(
                CipherDeclarationConformanceError::WindowConsistencyViolation {
                    check,
                    minimized_regression: Box::new(CipherDeclarationRegressionCase {
                        check,
                        sample: CipherDeclarationProductSample::RelatedWindowAndSlice(sample),
                    }),
                    error,
                },
            );
        }
    };
    if reresolved != sample.window {
        return Err(
            CipherDeclarationConformanceError::WindowConsistencyViolation {
                check,
                minimized_regression: Box::new(CipherDeclarationRegressionCase {
                    check,
                    sample: CipherDeclarationProductSample::RelatedWindowAndSlice(sample.clone()),
                }),
                error: super::interface::CipherDeclarationError::SliceWindowMismatch {
                    expected_starting_block_index: reresolved.starting_block_index(),
                    actual_starting_block_index: sample.window.starting_block_index(),
                    expected_byte_length: reresolved.slice_byte_length(),
                    actual_byte_length: sample.window.slice_byte_length(),
                    expected_is_final: reresolved.is_final_deployment_slice(),
                    actual_is_final: sample.window.is_final_deployment_slice(),
                },
            },
        );
    }
    verify_slice_valid(check, sample.slice_product)
}

pub(super) fn in_folder_boundary_cases() -> Vec<CipherDeclarationRegressionCase> {
    let mut cases = Vec::new();
    for iv_form in CipherIvFormDescriptor::ALL {
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
            sample: CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
                CipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(iv_form),
                    view: None,
                },
            )),
        });
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::IvMalformedRefusal,
            sample: CipherDeclarationProductSample::CipherIv(CipherIvProduct {
                form_descriptor: iv_form,
                encoding: Vec::new(),
            }),
        });
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::SingleUseIvValidRoundTrip,
            sample: CipherDeclarationProductSample::SingleUseCipherIv(
                build_single_use_cipher_iv_product(
                    SingleUseCipherIvProductConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        view: None,
                    },
                ),
            ),
        });
    }
    for slice_form in CipherSliceFormDescriptor::ALL {
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::SliceValidRoundTrip,
            sample: CipherDeclarationProductSample::CipherSlice(build_cipher_slice_product(
                CipherSliceProductConstructorParamsOverrides {
                    form_descriptor: Some(slice_form),
                    view: None,
                },
            )),
        });
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::SliceMalformedRefusal,
            sample: CipherDeclarationProductSample::CipherSlice(CipherSliceProduct {
                form_descriptor: slice_form,
                encoding: Vec::new(),
            }),
        });
        cases.push(CipherDeclarationRegressionCase {
            check: CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
            sample: CipherDeclarationProductSample::RelatedWindowAndSlice(Box::new(
                build_related_cipher_window_and_slice_sample(
                    RelatedCipherWindowAndSliceSampleOverrides {
                        slice_form: Some(slice_form),
                        ..RelatedCipherWindowAndSliceSampleOverrides::default()
                    },
                ),
            )),
        });
    }
    cases
}
