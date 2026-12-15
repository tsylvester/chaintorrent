//! Execution engine for [`run_deployment_identity_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    build_single_use_commit_params,
};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, EntitlementIdFormDescriptor, InternalAdmissionReturn,
    InternalBytesReturn, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use super::mock::{DeploymentIdConstructorParamsOverrides, build_deployment_id};
use super::mock_conformance::{
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDeps,
    DeploymentIdentityConformanceError, DeploymentIdentityConformanceParams,
    DeploymentIdentityConformancePayload, DeploymentIdentityConformanceReturn,
    DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityProductSample,
    DeploymentIdentityRegressionCase, reconstruct_single_use_deployment_id,
};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, round_trip_content_terms, round_trip_deployment_id,
    round_trip_entitlement_id, round_trip_interval_index, round_trip_param_digest,
    round_trip_payment_asset, round_trip_principal_id, round_trip_suite_id,
};
use super::mock_malformed::{
    arb_malformed_compatibility_suite_id, arb_malformed_deployment_id,
    arb_malformed_entitlement_id, arb_malformed_interval_index, arb_malformed_parameter_set_digest,
    arb_malformed_principal_id, arb_malformed_single_use_deployment_id,
};
use super::mock_malformed_assets::{
    arb_malformed_content_terms_product, arb_malformed_payment_asset_id,
};
use super::mock_proptest::{
    arb_compatibility_suite_id, arb_content_terms_product_for_form, arb_deployment_id,
    arb_entitlement_id_for_form, arb_interval_index_for_form, arb_parameter_set_digest,
    arb_payment_asset_id_for_form, arb_principal_id_for_form, arb_single_use_deployment_id,
};

fn verify_round_trip_bytes(
    regression: &DeploymentIdentityRegressionCase,
    first_bytes: &[u8],
    reencoded: InternalBytesReturn,
) -> DeploymentIdentityConformanceReturn {
    let check = regression.check;
    let second_bytes =
        reencoded.map_err(
            |error| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error,
            },
        )?;
    if first_bytes != second_bytes.as_slice() {
        return Err(
            DeploymentIdentityConformanceError::NonDeterministicReencode {
                check: DeploymentIdentityConformanceCheck::DeterministicReencode,
                minimized_regression: regression.clone(),
                first_byte_length: first_bytes.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_refusal_outcome<V>(
    regression: &DeploymentIdentityRegressionCase,
    decoded: InternalAdmissionReturn<V>,
) -> DeploymentIdentityConformanceReturn {
    match decoded {
        Err(_) => Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 }),
        Ok(_) => Err(
            DeploymentIdentityConformanceError::MalformedSampleAccepted {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        ),
    }
}

fn verify_valid_single_use_sample(
    regression: &DeploymentIdentityRegressionCase,
    form_descriptor: DeploymentIdFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> DeploymentIdentityConformanceReturn {
    let check = regression.check;
    let first_su =
        reconstruct_single_use_deployment_id(form_descriptor, single_use_form_descriptor, encoding)
            .map_err(
                |error| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: regression.clone(),
                    error,
                },
            )?;
    let view = first_su
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(
            |error| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error,
            },
        )?;
    let second_su = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(
        |error| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression.clone(),
            error,
        },
    )?;
    let second_bytes = second_su.wrapper.expose_secret_bytes();
    if encoding != second_bytes {
        return Err(
            DeploymentIdentityConformanceError::NonDeterministicReencode {
                check: DeploymentIdentityConformanceCheck::DeterministicReencode,
                minimized_regression: regression.clone(),
                first_byte_length: encoding.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    first_su
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides::default(),
        ))
        .map_err(
            |commit_err| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error: commit_err.reason,
            },
        )?;
    second_su
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .map_err(
            |commit_err| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error: commit_err.reason,
            },
        )?;
    Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_malformed_single_use_sample(
    regression: &DeploymentIdentityRegressionCase,
    form_descriptor: DeploymentIdFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> DeploymentIdentityConformanceReturn {
    let Ok(su_product) =
        reconstruct_single_use_deployment_id(form_descriptor, single_use_form_descriptor, encoding)
    else {
        return Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 });
    };
    verify_refusal_outcome(
        regression,
        su_product.decode_receipt(DeploymentIdReceiptParams {
            accepted_form: form_descriptor,
        }),
    )
}

fn verify_regression_case(
    regression: &DeploymentIdentityRegressionCase,
) -> DeploymentIdentityConformanceReturn {
    match regression.check {
        DeploymentIdentityConformanceCheck::ValidRoundTrip
        | DeploymentIdentityConformanceCheck::DeterministicReencode => match &regression.sample {
            DeploymentIdentityProductSample::DeploymentId(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_deployment_id(p))
            }
            DeploymentIdentityProductSample::SingleUseDeploymentId {
                form_descriptor,
                single_use_form_descriptor,
                encoding,
            } => verify_valid_single_use_sample(
                regression,
                *form_descriptor,
                *single_use_form_descriptor,
                encoding,
            ),
            DeploymentIdentityProductSample::CompatibilitySuiteId(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_suite_id(p))
            }
            DeploymentIdentityProductSample::ParameterSetDigest(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_param_digest(p))
            }
            DeploymentIdentityProductSample::PrincipalId(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_principal_id(p))
            }
            DeploymentIdentityProductSample::EntitlementId(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_entitlement_id(p))
            }
            DeploymentIdentityProductSample::IntervalIndex(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_interval_index(p))
            }
            DeploymentIdentityProductSample::PaymentAssetId(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_payment_asset(p))
            }
            DeploymentIdentityProductSample::ContentTerms(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_content_terms(p))
            }
        },
        DeploymentIdentityConformanceCheck::MalformedRejected => match &regression.sample {
            DeploymentIdentityProductSample::DeploymentId(p) => {
                verify_refusal_outcome(regression, round_trip_deployment_id(p))
            }
            DeploymentIdentityProductSample::SingleUseDeploymentId {
                form_descriptor,
                single_use_form_descriptor,
                encoding,
            } => verify_malformed_single_use_sample(
                regression,
                *form_descriptor,
                *single_use_form_descriptor,
                encoding,
            ),
            DeploymentIdentityProductSample::CompatibilitySuiteId(p) => {
                verify_refusal_outcome(regression, round_trip_suite_id(p))
            }
            DeploymentIdentityProductSample::ParameterSetDigest(p) => {
                verify_refusal_outcome(regression, round_trip_param_digest(p))
            }
            DeploymentIdentityProductSample::PrincipalId(p) => {
                verify_refusal_outcome(regression, round_trip_principal_id(p))
            }
            DeploymentIdentityProductSample::EntitlementId(p) => {
                verify_refusal_outcome(regression, round_trip_entitlement_id(p))
            }
            DeploymentIdentityProductSample::IntervalIndex(p) => {
                verify_refusal_outcome(regression, round_trip_interval_index(p))
            }
            DeploymentIdentityProductSample::PaymentAssetId(p) => {
                verify_refusal_outcome(regression, round_trip_payment_asset(p))
            }
            DeploymentIdentityProductSample::ContentTerms(p) => {
                verify_refusal_outcome(regression, round_trip_content_terms(p))
            }
        },
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: DeploymentIdentityConformanceParams,
    check: DeploymentIdentityConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> DeploymentIdentityProductSample,
) -> DeploymentIdentityConformanceReturn {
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
        let candidate = DeploymentIdentityRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(DeploymentIdentityConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = DeploymentIdentityRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = DeploymentIdentityRegressionCase {
                check,
                sample: DeploymentIdentityProductSample::DeploymentId(build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                )),
            };
            Err(
                DeploymentIdentityConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

struct FormStrategyPair<T> {
    valid_strategy: BoxedStrategy<T>,
    malformed_strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> DeploymentIdentityProductSample,
}

fn run_form_pair<T: std::fmt::Debug + 'static>(
    params: DeploymentIdentityConformanceParams,
    pair: FormStrategyPair<T>,
) -> DeploymentIdentityConformanceReturn {
    let valid_count = run_seeded_strategy(
        params,
        DeploymentIdentityConformanceCheck::ValidRoundTrip,
        pair.valid_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    let malformed_count = run_seeded_strategy(
        params,
        DeploymentIdentityConformanceCheck::MalformedRejected,
        pair.malformed_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    Ok(DeploymentIdentityConformanceSuccessReturn {
        cases_verified: valid_count + malformed_count,
    })
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip and shrinking malformed-encoding refusal checks across all nine boundary products.
pub fn run_deployment_identity_form_conformance(
    _deps: &DeploymentIdentityConformanceDeps,
    params: DeploymentIdentityConformanceParams,
    payload: DeploymentIdentityConformancePayload,
) -> DeploymentIdentityConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified += verify_regression_case(boundary_case)?.cases_verified;
    }
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_strategy: arb_deployment_id(),
            malformed_strategy: arb_malformed_deployment_id(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::DeploymentId,
        },
    )?
    .cases_verified;
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_strategy: arb_single_use_deployment_id(),
            malformed_strategy: arb_malformed_single_use_deployment_id(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::from_single_use_deployment_id,
        },
    )?
    .cases_verified;
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_strategy: arb_compatibility_suite_id(),
            malformed_strategy: arb_malformed_compatibility_suite_id(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::CompatibilitySuiteId,
        },
    )?
    .cases_verified;
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_strategy: arb_parameter_set_digest(),
            malformed_strategy: arb_malformed_parameter_set_digest(
                ParameterSetDigestFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::ParameterSetDigest,
        },
    )?
    .cases_verified;
    for form in PrincipalIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_principal_id_for_form(form),
                malformed_strategy: arb_malformed_principal_id(form),
                wrap_sample: DeploymentIdentityProductSample::PrincipalId,
            },
        )?
        .cases_verified;
    }
    for form in EntitlementIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_entitlement_id_for_form(form),
                malformed_strategy: arb_malformed_entitlement_id(form),
                wrap_sample: DeploymentIdentityProductSample::EntitlementId,
            },
        )?
        .cases_verified;
    }
    for form in IntervalIndexFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_interval_index_for_form(form),
                malformed_strategy: arb_malformed_interval_index(form),
                wrap_sample: DeploymentIdentityProductSample::IntervalIndex,
            },
        )?
        .cases_verified;
    }
    for form in PaymentAssetIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_payment_asset_id_for_form(form),
                malformed_strategy: arb_malformed_payment_asset_id(form),
                wrap_sample: DeploymentIdentityProductSample::PaymentAssetId,
            },
        )?
        .cases_verified;
    }
    for form in ContentTermsFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_content_terms_product_for_form(form),
                malformed_strategy: arb_malformed_content_terms_product(form),
                wrap_sample: DeploymentIdentityProductSample::ContentTerms,
            },
        )?
        .cases_verified;
    }
    Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified })
}
