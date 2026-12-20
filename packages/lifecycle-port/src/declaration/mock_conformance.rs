//! Reusable four-slot form conformance runner [`run_lifecycle_declaration_form_conformance`] for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::cell::Cell;

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface_error::LifecycleDeclarationError;
use super::interface_products::{
    LifecycleAuthorizationReceiptParams, LifecycleCommandProductReceiptParams,
    LifecycleExpectedCommandRelation, LifecycleOutcomeProductReceiptParams,
};
use super::mock_conformance_replay::{
    replay_regression_case, verify_authorization_valid, verify_command_valid, verify_outcome_valid,
};
pub use super::mock_conformance_types::{
    LifecycleDeclarationRegressionCase, LifecycleDeclarationRegressionCaseOverrides,
    LifecycleFormConformanceCheck, LifecycleFormConformanceDeps,
    LifecycleFormConformanceDepsOverrides, LifecycleFormConformanceError,
    LifecycleFormConformanceParams, LifecycleFormConformanceParamsOverrides,
    LifecycleFormConformancePayload, LifecycleFormConformancePayloadOverrides,
    LifecycleFormConformanceReturn, LifecycleFormConformanceSuccessReturn,
    LifecycleFormConformanceSuccessReturnOverrides, LifecycleProductSample,
    build_lifecycle_declaration_regression_case, build_lifecycle_form_conformance_deps,
    build_lifecycle_form_conformance_params, build_lifecycle_form_conformance_payload,
    build_lifecycle_form_conformance_success_return,
};
use super::mock_malformed::{
    arb_malformed_lifecycle_command_product, arb_malformed_lifecycle_outcome_product,
    arb_malformed_single_use_lifecycle_authorization, arb_mismatched_lifecycle_input_pair,
};
use super::mock_outcomes::RelatedLifecycleInputPair;
use super::mock_proptest::{
    all_authorization_forms, all_command_forms, all_outcome_forms,
    arb_lifecycle_command_product_for_form, arb_single_use_lifecycle_authorization_for_form,
};
use super::mock_proptest_outcomes::{
    arb_lifecycle_outcome_product_for_form, arb_related_lifecycle_input_pair,
};

fn make_runner(params: LifecycleFormConformanceParams, strategy_index: u32) -> TestRunner {
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut seed = params.seed;
    let salt = strategy_index.to_le_bytes();
    for (dst, src) in seed.iter_mut().zip(salt.iter()) {
        *dst ^= *src;
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    TestRunner::new_with_rng(config, rng)
}

fn run_proptest_strategy<T, F, E>(
    params: LifecycleFormConformanceParams,
    strategy_index: &mut u32,
    strategy: BoxedStrategy<T>,
    check: LifecycleFormConformanceCheck,
    verify: F,
    mut to_error: E,
) -> Result<usize, LifecycleFormConformanceError>
where
    T: std::fmt::Debug,
    F: Fn(&T) -> Result<(), LifecycleFormConformanceError>,
    E: FnMut(T) -> LifecycleFormConformanceError,
{
    let mut runner = make_runner(params, *strategy_index);
    *strategy_index = strategy_index.wrapping_add(1);
    let verified = Cell::new(0_usize);
    let outcome = runner.run(&strategy, |sample| {
        verify(&sample).map_err(|err| TestCaseError::fail(err.to_string()))?;
        verified.set(verified.get() + 1);
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(verified.get()),
        Err(TestError::Fail(_, minimal)) => Err(to_error(minimal)),
        Err(TestError::Abort(reason)) => Err(LifecycleFormConformanceError::valid_sample_failed(
            check,
            build_lifecycle_declaration_regression_case(
                LifecycleDeclarationRegressionCaseOverrides {
                    check: Some(check),
                    ..Default::default()
                },
            ),
            LifecycleDeclarationError::UnknownIdentifierName {
                domain: super::interface::LifecycleDeclarationDomain::Domain,
                unrecognized_name: reason.to_string(),
            },
        )),
    }
}

/// Runs persisted regression replay ahead of seeded `proptest` valid, commit, durable-slot, and malformed-encoding checks across all lifecycle product forms.
pub fn run_lifecycle_declaration_form_conformance(
    _deps: &LifecycleFormConformanceDeps,
    params: LifecycleFormConformanceParams,
    payload: LifecycleFormConformancePayload,
) -> LifecycleFormConformanceReturn {
    let mut cases_verified = 0_usize;
    for regression in &payload.regression_cases {
        replay_regression_case(regression)?;
        cases_verified += 1;
    }

    let mut strategy_index = 0_u32;
    for form in all_command_forms() {
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_lifecycle_command_product_for_form(form),
            LifecycleFormConformanceCheck::CommandValidRoundTrip,
            verify_command_valid,
            |minimal| {
                verify_command_valid(&minimal).expect_err("minimized command sample must fail")
            },
        )?;
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_malformed_lifecycle_command_product(form),
            LifecycleFormConformanceCheck::CommandMalformedRejected,
            |sample| {
                if sample
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: sample.form_descriptor(),
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        LifecycleFormConformanceCheck::CommandMalformedRejected,
                        LifecycleDeclarationRegressionCase {
                            check: LifecycleFormConformanceCheck::CommandMalformedRejected,
                            sample: LifecycleProductSample::Command(sample.clone()),
                        },
                    ));
                }
                Ok(())
            },
            |minimal| {
                LifecycleFormConformanceError::malformed_accepted(
                    LifecycleFormConformanceCheck::CommandMalformedRejected,
                    LifecycleDeclarationRegressionCase {
                        check: LifecycleFormConformanceCheck::CommandMalformedRejected,
                        sample: LifecycleProductSample::Command(minimal),
                    },
                )
            },
        )?;
    }

    for form in all_authorization_forms() {
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_single_use_lifecycle_authorization_for_form(form),
            LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
            |sample| verify_authorization_valid(form, sample.wrapper.expose_secret_bytes()),
            |minimal| {
                verify_authorization_valid(form, minimal.wrapper.expose_secret_bytes())
                    .expect_err("minimized authorization sample must fail")
            },
        )?;
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_malformed_single_use_lifecycle_authorization(form),
            LifecycleFormConformanceCheck::AuthorizationMalformedRejected,
            |sample| {
                if sample
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: sample.form_descriptor(),
                        expected_command: None,
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        LifecycleFormConformanceCheck::AuthorizationMalformedRejected,
                        LifecycleDeclarationRegressionCase {
                            check: LifecycleFormConformanceCheck::AuthorizationMalformedRejected,
                            sample: LifecycleProductSample::Authorization {
                                form_descriptor: form,
                                encoding: sample.wrapper.expose_secret_bytes().to_vec(),
                            },
                        },
                    ));
                }
                Ok(())
            },
            |minimal| {
                LifecycleFormConformanceError::malformed_accepted(
                    LifecycleFormConformanceCheck::AuthorizationMalformedRejected,
                    LifecycleDeclarationRegressionCase {
                        check: LifecycleFormConformanceCheck::AuthorizationMalformedRejected,
                        sample: LifecycleProductSample::Authorization {
                            form_descriptor: form,
                            encoding: minimal.wrapper.expose_secret_bytes().to_vec(),
                        },
                    },
                )
            },
        )?;
    }

    cases_verified += run_proptest_strategy(
        params,
        &mut strategy_index,
        arb_related_lifecycle_input_pair(),
        LifecycleFormConformanceCheck::RelatedPairValidRoundTrip,
        |pair: &RelatedLifecycleInputPair| {
            pair.authorization
                .decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: pair.authorization.form_descriptor(),
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command: &pair.command,
                        accepted_command_form: pair.command.form_descriptor(),
                    }),
                })
                .map(|_| ())
                .map_err(|error| {
                    LifecycleFormConformanceError::valid_sample_failed(
                        LifecycleFormConformanceCheck::RelatedPairValidRoundTrip,
                        LifecycleDeclarationRegressionCase {
                            check: LifecycleFormConformanceCheck::RelatedPairValidRoundTrip,
                            sample: LifecycleProductSample::RelatedPair {
                                command: pair.command.clone(),
                                authorization_form: pair.authorization.form_descriptor(),
                                authorization_encoding: pair
                                    .authorization
                                    .wrapper
                                    .expose_secret_bytes()
                                    .to_vec(),
                            },
                        },
                        error,
                    )
                })
        },
        |minimal| {
            let error = minimal
                .authorization
                .decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: minimal.authorization.form_descriptor(),
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command: &minimal.command,
                        accepted_command_form: minimal.command.form_descriptor(),
                    }),
                })
                .expect_err("minimized related lifecycle input pair must fail");
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::RelatedPairValidRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::RelatedPairValidRoundTrip,
                    sample: LifecycleProductSample::RelatedPair {
                        command: minimal.command,
                        authorization_form: minimal.authorization.form_descriptor(),
                        authorization_encoding: minimal
                            .authorization
                            .wrapper
                            .expose_secret_bytes()
                            .to_vec(),
                    },
                },
                error,
            )
        },
    )?;

    cases_verified += run_proptest_strategy(
        params,
        &mut strategy_index,
        arb_mismatched_lifecycle_input_pair(),
        LifecycleFormConformanceCheck::RelatedPairMismatchRejected,
        |pair: &RelatedLifecycleInputPair| {
            if pair
                .authorization
                .decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: pair.authorization.form_descriptor(),
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command: &pair.command,
                        accepted_command_form: pair.command.form_descriptor(),
                    }),
                })
                .is_ok()
            {
                return Err(LifecycleFormConformanceError::malformed_accepted(
                    LifecycleFormConformanceCheck::RelatedPairMismatchRejected,
                    LifecycleDeclarationRegressionCase {
                        check: LifecycleFormConformanceCheck::RelatedPairMismatchRejected,
                        sample: LifecycleProductSample::RelatedPair {
                            command: pair.command.clone(),
                            authorization_form: pair.authorization.form_descriptor(),
                            authorization_encoding: pair
                                .authorization
                                .wrapper
                                .expose_secret_bytes()
                                .to_vec(),
                        },
                    },
                ));
            }
            Ok(())
        },
        |minimal| {
            LifecycleFormConformanceError::malformed_accepted(
                LifecycleFormConformanceCheck::RelatedPairMismatchRejected,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::RelatedPairMismatchRejected,
                    sample: LifecycleProductSample::RelatedPair {
                        command: minimal.command,
                        authorization_form: minimal.authorization.form_descriptor(),
                        authorization_encoding: minimal
                            .authorization
                            .wrapper
                            .expose_secret_bytes()
                            .to_vec(),
                    },
                },
            )
        },
    )?;

    for form in all_outcome_forms() {
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_lifecycle_outcome_product_for_form(form),
            LifecycleFormConformanceCheck::OutcomeValidRoundTrip,
            verify_outcome_valid,
            |minimal| {
                verify_outcome_valid(&minimal).expect_err("minimized outcome sample must fail")
            },
        )?;
        cases_verified += run_proptest_strategy(
            params,
            &mut strategy_index,
            arb_malformed_lifecycle_outcome_product(form),
            LifecycleFormConformanceCheck::OutcomeMalformedRejected,
            |sample| {
                if sample
                    .decode_receipt(LifecycleOutcomeProductReceiptParams {
                        accepted_form: sample.form_descriptor(),
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        LifecycleFormConformanceCheck::OutcomeMalformedRejected,
                        LifecycleDeclarationRegressionCase {
                            check: LifecycleFormConformanceCheck::OutcomeMalformedRejected,
                            sample: LifecycleProductSample::Outcome(sample.clone()),
                        },
                    ));
                }
                Ok(())
            },
            |minimal| {
                LifecycleFormConformanceError::malformed_accepted(
                    LifecycleFormConformanceCheck::OutcomeMalformedRejected,
                    LifecycleDeclarationRegressionCase {
                        check: LifecycleFormConformanceCheck::OutcomeMalformedRejected,
                        sample: LifecycleProductSample::Outcome(minimal),
                    },
                )
            },
        )?;
    }

    Ok(LifecycleFormConformanceSuccessReturn { cases_verified })
}
