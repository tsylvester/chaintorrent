//! Execution engine for [`run_identity_declaration_conformance`] with persisted regression replay and seeded `proptest` strategy verification across all three boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_conformance::{
    IdentityDeclarationConformanceCheck, IdentityDeclarationConformanceDeps,
    IdentityDeclarationConformanceError, IdentityDeclarationConformanceParams,
    IdentityDeclarationConformancePayload, IdentityDeclarationConformanceReturn,
    IdentityDeclarationConformanceSuccessReturn, IdentityDeclarationProductSample,
    IdentityDeclarationRegressionCase, InternalConformanceUnitReturn,
};
use super::interface_products::{
    DidAnchorRecordConstructorParams, DidAnchorRecordProduct, DidAnchorRecordReceiptParams,
    EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentProduct,
    EscrowIdentityCommitmentReceiptParams, PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
};
use super::mock_malformed::{
    arb_malformed_did_anchor_record_product, arb_malformed_escrow_identity_commitment_product,
    arb_malformed_publisher_authority_binding_product,
};
use super::mock_proptest::{
    arb_did_anchor_record_product_for_form, arb_escrow_identity_commitment_product_for_form,
    arb_publisher_authority_binding_product_for_form,
};

fn verify_publisher_binding_valid(
    check: IdentityDeclarationConformanceCheck,
    product: &PublisherAuthorityBindingProduct,
) -> InternalConformanceUnitReturn {
    let regression = || {
        Box::new(IdentityDeclarationRegressionCase {
            check,
            sample: IdentityDeclarationProductSample::PublisherBinding(product.clone()),
        })
    };
    let form = product.form_descriptor();
    let view = product
        .decode_receipt(PublisherAuthorityBindingReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression(),
                error,
            },
        )?;
    let reencoded =
        PublisherAuthorityBindingProduct::try_new(PublisherAuthorityBindingConstructorParams {
            form_descriptor: form,
            view,
        })
        .map_err(|error| {
            IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression(),
                error,
            }
        })?;
    if product.encoding != reencoded.encoding {
        return Err(
            IdentityDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: regression(),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_escrow_valid(
    check: IdentityDeclarationConformanceCheck,
    product: &EscrowIdentityCommitmentProduct,
) -> InternalConformanceUnitReturn {
    let regression = || {
        Box::new(IdentityDeclarationRegressionCase {
            check,
            sample: IdentityDeclarationProductSample::EscrowCommitment(product.clone()),
        })
    };
    let form = product.form_descriptor();
    let view = product
        .decode_receipt(EscrowIdentityCommitmentReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression(),
                error,
            },
        )?;
    let reencoded =
        EscrowIdentityCommitmentProduct::try_new(EscrowIdentityCommitmentConstructorParams {
            form_descriptor: form,
            view,
        })
        .map_err(|error| {
            IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression(),
                error,
            }
        })?;
    if product.encoding != reencoded.encoding {
        return Err(
            IdentityDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: regression(),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_did_anchor_valid(
    check: IdentityDeclarationConformanceCheck,
    product: &DidAnchorRecordProduct,
) -> InternalConformanceUnitReturn {
    let regression = || {
        Box::new(IdentityDeclarationRegressionCase {
            check,
            sample: IdentityDeclarationProductSample::DidAnchorRecord(product.clone()),
        })
    };
    let form = product.form_descriptor();
    let view = product
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression(),
                error,
            },
        )?;
    let reencoded = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(
        |error| IdentityDeclarationConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression(),
            error,
        },
    )?;
    if product.encoding != reencoded.encoding {
        return Err(
            IdentityDeclarationConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: regression(),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_sample_refused(
    check: IdentityDeclarationConformanceCheck,
    sample: &IdentityDeclarationProductSample,
    is_empty_or_version_check: bool,
) -> InternalConformanceUnitReturn {
    let accepted = match sample {
        IdentityDeclarationProductSample::PublisherBinding(p) => p
            .decode_receipt(PublisherAuthorityBindingReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .is_ok(),
        IdentityDeclarationProductSample::EscrowCommitment(p) => p
            .decode_receipt(EscrowIdentityCommitmentReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .is_ok(),
        IdentityDeclarationProductSample::DidAnchorRecord(p) => p
            .decode_receipt(DidAnchorRecordReceiptParams {
                accepted_form: p.form_descriptor(),
            })
            .is_ok(),
    };
    if accepted {
        let minimized_regression = Box::new(IdentityDeclarationRegressionCase {
            check,
            sample: sample.clone(),
        });
        return Err(if is_empty_or_version_check {
            IdentityDeclarationConformanceError::EmptyOrUnsupportedVersionAccepted {
                check,
                minimized_regression,
            }
        } else {
            IdentityDeclarationConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression,
            }
        });
    }
    Ok(())
}

fn verify_regression_case(
    case: &IdentityDeclarationRegressionCase,
) -> InternalConformanceUnitReturn {
    match (case.check, &case.sample) {
        (
            IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip,
            IdentityDeclarationProductSample::PublisherBinding(p),
        ) => verify_publisher_binding_valid(case.check, p),
        (
            IdentityDeclarationConformanceCheck::EscrowCommitmentValidRoundTrip,
            IdentityDeclarationProductSample::EscrowCommitment(p),
        ) => verify_escrow_valid(case.check, p),
        (
            IdentityDeclarationConformanceCheck::DidAnchorRecordValidRoundTrip,
            IdentityDeclarationProductSample::DidAnchorRecord(p),
        ) => verify_did_anchor_valid(case.check, p),
        (
            IdentityDeclarationConformanceCheck::PublisherBindingMalformedRefusal
            | IdentityDeclarationConformanceCheck::EscrowCommitmentMalformedRefusal
            | IdentityDeclarationConformanceCheck::DidAnchorRecordMalformedRefusal,
            sample,
        ) => verify_sample_refused(case.check, sample, false),
        (IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused, sample) => {
            verify_sample_refused(case.check, sample, true)
        }
        (
            IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip
            | IdentityDeclarationConformanceCheck::EscrowCommitmentValidRoundTrip
            | IdentityDeclarationConformanceCheck::DidAnchorRecordValidRoundTrip,
            sample,
        ) => verify_sample_refused(case.check, sample, false),
    }
}

fn make_runner(params: IdentityDeclarationConformanceParams) -> TestRunner {
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    )
}

fn run_strategy<T, F>(
    runner: &mut TestRunner,
    strategy: BoxedStrategy<T>,
    check_item: F,
    samples_verified: &mut usize,
) -> InternalConformanceUnitReturn
where
    T: Clone + std::fmt::Debug,
    F: Fn(&T) -> InternalConformanceUnitReturn,
{
    let passed_count = std::cell::Cell::new(0_usize);
    let first_error: std::cell::RefCell<Option<IdentityDeclarationConformanceError>> =
        std::cell::RefCell::new(None);
    let outcome = runner.run(&strategy, |sample| match check_item(&sample) {
        Ok(()) => {
            passed_count.set(passed_count.get() + 1);
            Ok(())
        }
        Err(err) => {
            *first_error.borrow_mut() = Some(err);
            Err(TestCaseError::fail(
                "identity declaration conformance violation",
            ))
        }
    });
    *samples_verified += passed_count.get();
    match outcome {
        Ok(()) => Ok(()),
        Err(TestError::Fail(_, minimized)) => match check_item(&minimized) {
            Err(err) => Err(err),
            Ok(()) => Err(first_error
                .into_inner()
                .expect("failed proptest case recorded conformance error")),
        },
        Err(TestError::Abort(_)) => Err(first_error
            .into_inner()
            .expect("aborted proptest case recorded conformance error")),
    }
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions ahead of deterministic seeded `proptest` verification across all three owned boundary products.
pub fn run_identity_declaration_conformance(
    _deps: &IdentityDeclarationConformanceDeps,
    params: IdentityDeclarationConformanceParams,
    payload: IdentityDeclarationConformancePayload,
) -> IdentityDeclarationConformanceReturn {
    let mut verified_checks = BTreeSet::new();
    let mut regression_cases_verified: usize = 0;
    let mut samples_verified: usize = 0;

    for case in &payload.regression_cases {
        verify_regression_case(case)?;
        verified_checks.insert(case.check);
        regression_cases_verified += 1;
        samples_verified += 1;
    }

    let empty_and_version_samples = [
        IdentityDeclarationProductSample::PublisherBinding(PublisherAuthorityBindingProduct {
            form_descriptor: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
            encoding: Vec::new(),
        }),
        IdentityDeclarationProductSample::PublisherBinding(PublisherAuthorityBindingProduct {
            form_descriptor: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            encoding: vec![0_u8; 4],
        }),
        IdentityDeclarationProductSample::EscrowCommitment(EscrowIdentityCommitmentProduct {
            form_descriptor: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            encoding: Vec::new(),
        }),
        IdentityDeclarationProductSample::EscrowCommitment(EscrowIdentityCommitmentProduct {
            form_descriptor: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            encoding: vec![2_u8; 4],
        }),
        IdentityDeclarationProductSample::DidAnchorRecord(DidAnchorRecordProduct {
            form_descriptor: DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
            encoding: Vec::new(),
        }),
        IdentityDeclarationProductSample::DidAnchorRecord(DidAnchorRecordProduct {
            form_descriptor: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            encoding: vec![0xFF_u8; 4],
        }),
    ];
    for sample in &empty_and_version_samples {
        verify_sample_refused(
            IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused,
            sample,
            true,
        )?;
        samples_verified += 1;
    }
    verified_checks.insert(IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused);

    let mut runner = make_runner(params);

    for &form in &PublisherAuthorityBindingFormDescriptor::ALL {
        run_strategy(
            &mut runner,
            arb_publisher_authority_binding_product_for_form(form),
            |p| {
                verify_publisher_binding_valid(
                    IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip,
                    p,
                )
            },
            &mut samples_verified,
        )?;
    }
    verified_checks.insert(IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip);

    run_strategy(
        &mut runner,
        arb_malformed_publisher_authority_binding_product(),
        |p| {
            verify_sample_refused(
                IdentityDeclarationConformanceCheck::PublisherBindingMalformedRefusal,
                &IdentityDeclarationProductSample::PublisherBinding(p.clone()),
                false,
            )
        },
        &mut samples_verified,
    )?;
    verified_checks.insert(IdentityDeclarationConformanceCheck::PublisherBindingMalformedRefusal);

    for &form in &EscrowIdentityCommitmentFormDescriptor::ALL {
        run_strategy(
            &mut runner,
            arb_escrow_identity_commitment_product_for_form(form),
            |p| {
                verify_escrow_valid(
                    IdentityDeclarationConformanceCheck::EscrowCommitmentValidRoundTrip,
                    p,
                )
            },
            &mut samples_verified,
        )?;
    }
    verified_checks.insert(IdentityDeclarationConformanceCheck::EscrowCommitmentValidRoundTrip);

    run_strategy(
        &mut runner,
        arb_malformed_escrow_identity_commitment_product(),
        |p| {
            verify_sample_refused(
                IdentityDeclarationConformanceCheck::EscrowCommitmentMalformedRefusal,
                &IdentityDeclarationProductSample::EscrowCommitment(p.clone()),
                false,
            )
        },
        &mut samples_verified,
    )?;
    verified_checks.insert(IdentityDeclarationConformanceCheck::EscrowCommitmentMalformedRefusal);

    for &form in &DidAnchorRecordFormDescriptor::ALL {
        run_strategy(
            &mut runner,
            arb_did_anchor_record_product_for_form(form),
            |p| {
                verify_did_anchor_valid(
                    IdentityDeclarationConformanceCheck::DidAnchorRecordValidRoundTrip,
                    p,
                )
            },
            &mut samples_verified,
        )?;
    }
    verified_checks.insert(IdentityDeclarationConformanceCheck::DidAnchorRecordValidRoundTrip);

    run_strategy(
        &mut runner,
        arb_malformed_did_anchor_record_product(),
        |p| {
            verify_sample_refused(
                IdentityDeclarationConformanceCheck::DidAnchorRecordMalformedRefusal,
                &IdentityDeclarationProductSample::DidAnchorRecord(p.clone()),
                false,
            )
        },
        &mut samples_verified,
    )?;
    verified_checks.insert(IdentityDeclarationConformanceCheck::DidAnchorRecordMalformedRefusal);

    Ok(IdentityDeclarationConformanceSuccessReturn {
        verified_checks,
        regression_cases_verified,
        samples_verified,
    })
}
