//! Reusable four-slot product-form and `IC-09` release-admission conformance runner [`run_compatibility_suite_conformance`] replaying persisted regression fixtures and `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of seeded `proptest` execution.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use super::interface_error::{
    CompatibilitySuiteConformanceCheck, CompatibilitySuiteConformanceDeps,
    CompatibilitySuiteConformanceError, CompatibilitySuiteConformanceParams,
    CompatibilitySuiteConformancePayload, CompatibilitySuiteConformanceReturn,
    CompatibilitySuiteConformanceSuccessReturn, CompatibilitySuiteProductSample,
    CompatibilitySuiteRegressionCase,
};
use super::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
};
use super::interface_products::{
    AdmitDeploymentHashCardParams, CompatibilityStatementConstructorParams,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams,
    ReleaseCompatibilitySetConstructorParams, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetReceiptParams,
};
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
};
use super::mock_hash_card::{
    DeploymentHashCardConstructorParamsOverrides, build_deployment_hash_card_product,
};
use super::mock_malformed::{
    arb_malformed_compatibility_statement_product, arb_malformed_release_compatibility_set_product,
};
use super::mock_malformed_hash_card::{
    arb_malformed_deployment_hash_card_product, arb_unadmitted_release_and_hash_card_pair,
};
use super::mock_proptest::{
    arb_compatibility_statement_product_for_form, arb_release_compatibility_set_product_for_form,
};
use super::mock_proptest_hash_card::arb_deployment_hash_card_product_for_form;
use super::mock_proptest_pairs::arb_admitted_release_and_hash_card_pair_for_form;
use super::mock_release_and_conformance::{
    RelatedReleaseAndHashCardPairOverrides, ReleaseCompatibilitySetConstructorParamsOverrides,
    build_related_release_and_hash_card_pair, build_release_compatibility_set_product,
};

impl CompatibilitySuiteConformanceCheck {
    /// Complete ordered array of all eight closed [`CompatibilitySuiteConformanceCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::CompatibilityStatementValidRoundTrip,
        Self::CompatibilityStatementMalformedRefusal,
        Self::ReleaseCompatibilitySetValidRoundTrip,
        Self::ReleaseCompatibilitySetMalformedRefusal,
        Self::DeploymentHashCardValidRoundTrip,
        Self::DeploymentHashCardMalformedRefusal,
        Self::AdmittedReleaseAndHashCardPairValid,
        Self::UnadmittedReleaseAndHashCardPairRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompatibilityStatementValidRoundTrip => {
                "compatibility_statement_valid_round_trip"
            }
            Self::CompatibilityStatementMalformedRefusal => {
                "compatibility_statement_malformed_refusal"
            }
            Self::ReleaseCompatibilitySetValidRoundTrip => {
                "release_compatibility_set_valid_round_trip"
            }
            Self::ReleaseCompatibilitySetMalformedRefusal => {
                "release_compatibility_set_malformed_refusal"
            }
            Self::DeploymentHashCardValidRoundTrip => "deployment_hash_card_valid_round_trip",
            Self::DeploymentHashCardMalformedRefusal => "deployment_hash_card_malformed_refusal",
            Self::AdmittedReleaseAndHashCardPairValid => {
                "admitted_release_and_hash_card_pair_valid"
            }
            Self::UnadmittedReleaseAndHashCardPairRefusal => {
                "unadmitted_release_and_hash_card_pair_refusal"
            }
        }
    }
}

impl Display for CompatibilitySuiteConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => write!(
                f,
                "conformance check {} failed decode or admission: {error}",
                check.name()
            ),
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::MalformedOrUnadmittedSampleAccepted { check, .. } => write!(
                f,
                "conformance check {} accepted malformed or unadmitted sample",
                check.name()
            ),
        }
    }
}

impl Error for CompatibilitySuiteConformanceError {}

fn verify_statement_round_trip(
    regression: &CompatibilitySuiteRegressionCase,
    product: &CompatibilityStatementProduct,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    let reencoded =
        CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
            form_descriptor: form,
            view: decoded,
        })
        .map_err(
            |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    if reencoded.encoding != product.encoding {
        return Err(
            CompatibilitySuiteConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_release_set_round_trip(
    regression: &CompatibilitySuiteRegressionCase,
    product: &ReleaseCompatibilitySetProduct,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(ReleaseCompatibilitySetReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    let reencoded =
        ReleaseCompatibilitySetProduct::try_new(ReleaseCompatibilitySetConstructorParams {
            form_descriptor: form,
            view: decoded,
        })
        .map_err(
            |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    if reencoded.encoding != product.encoding {
        return Err(
            CompatibilitySuiteConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_hash_card_round_trip(
    regression: &CompatibilitySuiteRegressionCase,
    product: &DeploymentHashCardProduct,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: form,
            admitted_release_set: None,
        })
        .map_err(
            |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    let reencoded = DeploymentHashCardProduct::try_new(DeploymentHashCardConstructorParams {
        form_descriptor: form,
        view: decoded,
    })
    .map_err(
        |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        },
    )?;
    if reencoded.encoding != product.encoding {
        return Err(
            CompatibilitySuiteConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_regression_case(
    regression: &CompatibilitySuiteRegressionCase,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    match (&regression.check, &regression.sample) {
        (
            CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip,
            CompatibilitySuiteProductSample::CompatibilityStatement(product),
        ) => verify_statement_round_trip(regression, product),
        (
            CompatibilitySuiteConformanceCheck::CompatibilityStatementMalformedRefusal,
            CompatibilitySuiteProductSample::CompatibilityStatement(product),
        ) => match product.decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetValidRoundTrip,
            CompatibilitySuiteProductSample::ReleaseCompatibilitySet(product),
        ) => verify_release_set_round_trip(regression, product),
        (
            CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetMalformedRefusal,
            CompatibilitySuiteProductSample::ReleaseCompatibilitySet(product),
        ) => match product.decode_receipt(ReleaseCompatibilitySetReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            CompatibilitySuiteConformanceCheck::DeploymentHashCardValidRoundTrip,
            CompatibilitySuiteProductSample::DeploymentHashCard(product),
        ) => verify_hash_card_round_trip(regression, product),
        (
            CompatibilitySuiteConformanceCheck::DeploymentHashCardMalformedRefusal,
            CompatibilitySuiteProductSample::DeploymentHashCard(product),
        ) => match product.decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: product.form_descriptor(),
            admitted_release_set: None,
        }) {
            Err(_) => Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            CompatibilitySuiteConformanceCheck::AdmittedReleaseAndHashCardPairValid,
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair(pair),
        ) => {
            let hc_form = pair.hash_card.form_descriptor();
            let decoded_via_receipt = pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&pair.release_set),
                })
                .map_err(
                    |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            let decoded_via_admit = pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &pair.hash_card,
                })
                .map_err(
                    |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            if decoded_via_receipt != decoded_via_admit {
                return Err(
                    CompatibilitySuiteConformanceError::NonDeterministicReencode {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        first_byte_length: pair.hash_card.encoding.len(),
                        second_byte_length: pair.release_set.encoding.len(),
                    },
                );
            }
            Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
        }
        (
            CompatibilitySuiteConformanceCheck::UnadmittedReleaseAndHashCardPairRefusal,
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair(pair),
        ) => {
            let hc_form = pair.hash_card.form_descriptor();
            let receipt_res = pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&pair.release_set),
                });
            let admit_res = pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &pair.hash_card,
                });
            if receipt_res.is_err() && admit_res.is_err() {
                Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        _ => Err(
            CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        ),
    }
}

fn in_folder_boundary_cases() -> Vec<CompatibilitySuiteRegressionCase> {
    let mut cases = Vec::new();
    for form in CompatibilityStatementFormDescriptor::ALL {
        let stmt = build_compatibility_statement_product(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip,
            sample: CompatibilitySuiteProductSample::CompatibilityStatement(stmt),
        });
    }
    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        let rel = build_release_compatibility_set_product(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetValidRoundTrip,
            sample: CompatibilitySuiteProductSample::ReleaseCompatibilitySet(rel),
        });
    }
    for form in DeploymentHashCardFormDescriptor::ALL {
        let hc = build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::DeploymentHashCardValidRoundTrip,
            sample: CompatibilitySuiteProductSample::DeploymentHashCard(hc.clone()),
        });
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::AdmittedReleaseAndHashCardPairValid,
            sample: CompatibilitySuiteProductSample::ReleaseAndHashCardPair(
                build_related_release_and_hash_card_pair(RelatedReleaseAndHashCardPairOverrides {
                    release_set: None,
                    hash_card: Some(hc),
                }),
            ),
        });
    }
    cases
}

fn run_seeded_strategy<T: Clone + std::fmt::Debug + 'static>(
    params: CompatibilitySuiteConformanceParams,
    check: CompatibilitySuiteConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> CompatibilitySuiteProductSample,
) -> CompatibilitySuiteConformanceReturn {
    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let run_result = runner.run(&strategy, |item| {
        let candidate = CompatibilitySuiteRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(CompatibilitySuiteConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_case = CompatibilitySuiteRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_case)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = CompatibilitySuiteRegressionCase {
                check,
                sample: CompatibilitySuiteProductSample::CompatibilityStatement(
                    build_compatibility_statement_product(
                        CompatibilityStatementConstructorParamsOverrides::default(),
                    ),
                ),
            };
            Err(
                CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                    check,
                    minimized_regression: Box::new(fallback),
                },
            )
        }
    }
}

/// Reusable four-slot product-form and `IC-09` release-admission conformance runner replaying persisted regression cases and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of seeded `proptest` samples across all statement, release-set, and hash-card forms.
pub fn run_compatibility_suite_conformance(
    _deps: &CompatibilitySuiteConformanceDeps,
    params: CompatibilitySuiteConformanceParams,
    payload: CompatibilitySuiteConformancePayload,
) -> CompatibilitySuiteConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified += verify_regression_case(boundary_case)?.cases_verified;
    }

    for form in CompatibilityStatementFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip,
            arb_compatibility_statement_product_for_form(form),
            CompatibilitySuiteProductSample::CompatibilityStatement,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::CompatibilityStatementMalformedRefusal,
            arb_malformed_compatibility_statement_product(form),
            CompatibilitySuiteProductSample::CompatibilityStatement,
        )?
        .cases_verified;
    }

    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetValidRoundTrip,
            arb_release_compatibility_set_product_for_form(form),
            CompatibilitySuiteProductSample::ReleaseCompatibilitySet,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetMalformedRefusal,
            arb_malformed_release_compatibility_set_product(form),
            CompatibilitySuiteProductSample::ReleaseCompatibilitySet,
        )?
        .cases_verified;
    }

    for form in DeploymentHashCardFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::DeploymentHashCardValidRoundTrip,
            arb_deployment_hash_card_product_for_form(form),
            CompatibilitySuiteProductSample::DeploymentHashCard,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::DeploymentHashCardMalformedRefusal,
            arb_malformed_deployment_hash_card_product(form),
            CompatibilitySuiteProductSample::DeploymentHashCard,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::AdmittedReleaseAndHashCardPairValid,
            arb_admitted_release_and_hash_card_pair_for_form(form),
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CompatibilitySuiteConformanceCheck::UnadmittedReleaseAndHashCardPairRefusal,
            arb_unadmitted_release_and_hash_card_pair(form),
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair,
        )?
        .cases_verified;
    }

    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified })
}
