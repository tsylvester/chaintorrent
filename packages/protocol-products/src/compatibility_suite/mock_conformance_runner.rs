//! Boundary-fixture builder and four-slot seeded `proptest` conformance runner [`run_compatibility_suite_conformance`] for [`super`].

#![allow(clippy::expect_used)]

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
use super::interface_hash_card::DeploymentHashCardProduct;
use super::interface_products::{CompatibilityStatementProduct, ReleaseCompatibilitySetProduct};
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
};
use super::mock_conformance::verify_regression_case;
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

fn push_round_trip_and_version_cases(
    cases: &mut Vec<CompatibilitySuiteRegressionCase>,
    round_trip_check: CompatibilitySuiteConformanceCheck,
    valid_encoding: &[u8],
    wrap_encoding: impl Fn(Vec<u8>) -> CompatibilitySuiteProductSample,
) {
    cases.push(CompatibilitySuiteRegressionCase {
        check: round_trip_check,
        sample: wrap_encoding(valid_encoding.to_vec()),
    });
    cases.push(CompatibilitySuiteRegressionCase {
        check: CompatibilitySuiteConformanceCheck::EmptyEncodingRefused,
        sample: wrap_encoding(Vec::new()),
    });
    for bad_ver in [0_u8, 2_u8] {
        let mut ver_bytes = valid_encoding.to_vec();
        ver_bytes[0] = bad_ver;
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::UnsupportedVersionRefused,
            sample: wrap_encoding(ver_bytes),
        });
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
        push_round_trip_and_version_cases(
            &mut cases,
            CompatibilitySuiteConformanceCheck::StatementValidRoundTrip,
            &stmt.encoding,
            |encoding| {
                CompatibilitySuiteProductSample::Statement(CompatibilityStatementProduct {
                    form_descriptor: form,
                    encoding,
                })
            },
        );
    }
    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        let rel = build_release_compatibility_set_product(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        push_round_trip_and_version_cases(
            &mut cases,
            CompatibilitySuiteConformanceCheck::ReleaseSetValidRoundTrip,
            &rel.encoding,
            |encoding| {
                CompatibilitySuiteProductSample::ReleaseSet(ReleaseCompatibilitySetProduct {
                    form_descriptor: form,
                    encoding,
                })
            },
        );
    }
    for form in DeploymentHashCardFormDescriptor::ALL {
        let hc = build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        push_round_trip_and_version_cases(
            &mut cases,
            CompatibilitySuiteConformanceCheck::HashCardValidRoundTrip,
            &hc.encoding,
            |encoding| {
                CompatibilitySuiteProductSample::HashCard(DeploymentHashCardProduct {
                    form_descriptor: form,
                    encoding,
                })
            },
        );
        cases.push(CompatibilitySuiteRegressionCase {
            check: CompatibilitySuiteConformanceCheck::AdmittedReleasePairValid,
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
                sample: CompatibilitySuiteProductSample::Statement(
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

/// Reusable four-slot product-form and `IC-09@v2` release-admission conformance runner replaying persisted regression cases and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of explicit empty/unsupported-version checks and seeded `proptest` samples across all statement, release-set, and hash-card forms.
pub fn run_compatibility_suite_conformance(
    _deps: &CompatibilitySuiteConformanceDeps,
    params: CompatibilitySuiteConformanceParams,
    payload: CompatibilitySuiteConformancePayload,
) -> CompatibilitySuiteConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(regression)?.cases_verified);
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(boundary_case)?.cases_verified);
    }

    for form in CompatibilityStatementFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::StatementValidRoundTrip,
                arb_compatibility_statement_product_for_form(form),
                CompatibilitySuiteProductSample::Statement,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::StatementMalformedRefusal,
                arb_malformed_compatibility_statement_product(form),
                CompatibilitySuiteProductSample::Statement,
            )?
            .cases_verified,
        );
    }

    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::ReleaseSetValidRoundTrip,
                arb_release_compatibility_set_product_for_form(form),
                CompatibilitySuiteProductSample::ReleaseSet,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::ReleaseSetMalformedRefusal,
                arb_malformed_release_compatibility_set_product(form),
                CompatibilitySuiteProductSample::ReleaseSet,
            )?
            .cases_verified,
        );
    }

    for form in DeploymentHashCardFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::HashCardValidRoundTrip,
                arb_deployment_hash_card_product_for_form(form),
                CompatibilitySuiteProductSample::HashCard,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::HashCardMalformedRefusal,
                arb_malformed_deployment_hash_card_product(form),
                CompatibilitySuiteProductSample::HashCard,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::AdmittedReleasePairValid,
                arb_admitted_release_and_hash_card_pair_for_form(form),
                CompatibilitySuiteProductSample::ReleaseAndHashCardPair,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CompatibilitySuiteConformanceCheck::UnadmittedReleasePairRefused,
                arb_unadmitted_release_and_hash_card_pair(form),
                CompatibilitySuiteProductSample::ReleaseAndHashCardPair,
            )?
            .cases_verified,
        );
    }

    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified })
}
