//! Reusable consumer-contract test runner [`run_hashing_consumer_contract`] replaying persisted regression cases ahead
//! of accepted-form, unaccepted-descriptor, declared-bound, malformed-value, corrupted-domain, `ResumeByKey`, and
//! constant-time single-use recovery checks (`FileFailurePersistence::SourceParallel("proptest-regressions")`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::declaration::{HashingOperationKind, HashingStagePlanParams};
use crate::error::HashingDisposition;
use crate::port::{HashingPortParams, HashingPortPayload};

use super::call_hashing;
use super::interface::{HashingCallDeps, HashingCallParams};
use super::mock_consumer_bounds::verify_declared_boundary_acceptance_and_refusal;
use super::mock_consumer_malformed::verify_malformed_corrupted_resume_and_single_use_recovery;
use super::mock_consumer_unaccepted::verify_unaccepted_descriptors_and_cross_slot_mismatches;
use super::mock_contract_impls::build_single_member_call_deps;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractParams, HashingConsumerContractPayload, HashingConsumerContractReturn,
    HashingConsumerContractSuccessReturn, HashingConsumerRegressionExpectation,
    HashingProducerContractDeps, HashingProducerContractParams, HashingProducerContractPayload,
};
use super::mock_producer_runner::run_hashing_producer_contract;

pub(super) fn checked_consumer_tally(
    total: &mut usize,
    addend: usize,
    operation: HashingOperationKind,
) -> Result<(), HashingConsumerContractError> {
    *total = total
        .checked_add(addend)
        .ok_or_else(|| HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted,
            operation,
            detail: String::from("consumer cases_verified overflowed usize"),
        })?;
    Ok(())
}

pub(super) fn run_seeded_consumer_proptest<T, F>(
    params: HashingConsumerContractParams,
    failed_check: HashingConsumerContractCheck,
    fallback_operation: HashingOperationKind,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> Result<usize, HashingConsumerContractError>
where
    T: std::fmt::Debug + 'static,
    F: Fn(T) -> Result<usize, HashingConsumerContractError>,
{
    let config = Config {
        cases: params.generated_cases_per_check,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let verified_total = std::cell::Cell::new(0_usize);
    match runner.run(&strategy, |sample| match check_fn(sample) {
        Ok(n) => {
            verified_total.set(verified_total.get().saturating_add(n));
            Ok(())
        }
        Err(err) => Err(TestCaseError::fail(err.to_string())),
    }) {
        Ok(()) => Ok(verified_total.get()),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(shrunk)?;
            Err(HashingConsumerContractError {
                failed_check,
                operation: fallback_operation,
                detail: reason.to_string(),
            })
        }
        Err(TestError::Abort(reason)) => Err(HashingConsumerContractError {
            failed_check,
            operation: fallback_operation,
            detail: reason.to_string(),
        }),
    }
}

pub(super) fn assert_port_value_refusal(
    deps: &HashingConsumerContractDeps,
    failed_check: HashingConsumerContractCheck,
    plan_params: HashingStagePlanParams,
    payload: HashingPortPayload,
    expected_recovered_su: Option<&[SingleUseWrapper]>,
    label: &str,
) -> Result<usize, HashingConsumerContractError> {
    let operation = plan_params.operation_kind();
    let err = match deps.port.invoke(HashingPortParams { plan_params }, payload) {
        Err(e) => e,
        Ok(_) => {
            return Err(HashingConsumerContractError {
                failed_check,
                operation,
                detail: format!("{label}: port unexpectedly accepted refusal case"),
            });
        }
    };
    if err.disposition() != HashingDisposition::ValueRefusal {
        return Err(HashingConsumerContractError {
            failed_check,
            operation,
            detail: format!(
                "{label}: expected ValueRefusal disposition, got {}",
                err.disposition().name()
            ),
        });
    }
    let recovered = err.into_unconsumed_single_use_inputs();
    if let Some(expected_slice) = expected_recovered_su
        && recovered.as_slice() != expected_slice
    {
        return Err(HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal,
            operation,
            detail: format!(
                "{label}: recovered {} single-use wrappers, expected {} matching wrappers",
                recovered.len(),
                expected_slice.len()
            ),
        });
    }
    for wrapper in recovered {
        wrapper
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .map_err(|commit_err| HashingConsumerContractError {
                failed_check: HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal,
                operation,
                detail: format!(
                    "{label}: recovered SingleUseWrapper failed OutputEmission commit: {}",
                    commit_err.reason
                ),
            })?;
    }
    Ok(1)
}

pub(super) fn assert_call_accepted(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
    failed_check: HashingConsumerContractCheck,
    plan_params: HashingStagePlanParams,
    payload: HashingPortPayload,
    label: &str,
) -> Result<usize, HashingConsumerContractError> {
    let operation = plan_params.operation_kind();
    call_hashing(
        call_deps,
        HashingCallParams {
            identifier: deps.declaration.identifier(),
            plan_params,
        },
        payload,
    )
    .map(|_| 1_usize)
    .map_err(|err| HashingConsumerContractError {
        failed_check,
        operation,
        detail: format!("{label}: accepted case failed with {err}"),
    })
}

/// Reusable four-slot consumer-contract test runner verifying accepted-form and declared-bound acceptance, unaccepted
/// closed form-descriptor refusal, malformed/corrupted/`ResumeByKey` `ValueRefusal`, and constant-time single-use
/// input recovery.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v3, BRANCH-CONSUMER-CONTRACT-ZERO-CASE-BUDGET-REFUSED
/// // Contract: run_hashing_consumer_contract refuses generated_cases_per_check == 0 ahead of executing cases.
/// // Arrange: a stub IHashingPort, built consumer-contract deps, and generated_cases_per_check 0.
/// // Act: invoke run_hashing_consumer_contract.
/// // Assert: returns Err(HashingConsumerContractError) equal to the expected whole ZeroConsumerCasesExecuted CommitMerkle zero-budget error.
/// use std::sync::Arc;
/// use hashing_port::call::{
///     HashingConsumerContractCheck, HashingConsumerContractError,
///     HashingConsumerContractParamsOverrides, build_hashing_consumer_contract_deps,
///     build_hashing_consumer_contract_params, build_hashing_consumer_contract_payload,
///     run_hashing_consumer_contract,
/// };
/// use hashing_port::declaration::HashingOperationKind;
/// use hashing_port::port::{
///     HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort,
/// };
///
/// struct UnusedPort;
/// impl IHashingPort for UnusedPort {
///     fn invoke(&self, _params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
///         unreachable!("zero budget refuses before invocation")
///     }
/// }
///
/// // Arrange
/// let deps = build_hashing_consumer_contract_deps(Arc::new(UnusedPort), Default::default());
/// let params = build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
///     seed: None,
///     generated_cases_per_check: Some(0),
/// });
/// let payload = build_hashing_consumer_contract_payload(Default::default());
///
/// // Act
/// let err = run_hashing_consumer_contract(&deps, params, payload)
///     .expect_err("zero generation budget must fail");
///
/// // Assert
/// assert_eq!(
///     err,
///     HashingConsumerContractError {
///         failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted,
///         operation: HashingOperationKind::CommitMerkle,
///         detail: String::from("generated_cases_per_check must be >= 1"),
///     }
/// );
/// ```
pub fn run_hashing_consumer_contract(
    deps: &HashingConsumerContractDeps,
    params: HashingConsumerContractParams,
    payload: HashingConsumerContractPayload,
) -> HashingConsumerContractReturn {
    if params.generated_cases_per_check == 0 {
        return Err(HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("generated_cases_per_check must be >= 1"),
        });
    }

    let call_deps = build_single_member_call_deps(&deps.declaration, &deps.port);
    let mut cases_verified = 0_usize;

    for reg_case in payload.regression_cases {
        let op = reg_case.plan_params.operation_kind();
        let verified = match reg_case.expectation {
            HashingConsumerRegressionExpectation::Succeeds => assert_call_accepted(
                &call_deps,
                deps,
                HashingConsumerContractCheck::AcceptedFormCombinationSucceeds,
                reg_case.plan_params,
                reg_case.payload,
                "regression_succeeds",
            )?,
            HashingConsumerRegressionExpectation::FailsWithValueRefusal => {
                assert_port_value_refusal(
                    deps,
                    HashingConsumerContractCheck::MalformedOrInvalidValueRefused,
                    reg_case.plan_params,
                    reg_case.payload,
                    Some(&reg_case.expected_recovered_single_use_inputs),
                    "regression_value_refusal",
                )?
            }
        };
        checked_consumer_tally(&mut cases_verified, verified, op)?;
    }

    let producer_ok = run_hashing_producer_contract(
        &HashingProducerContractDeps {
            declaration: deps.declaration.clone(),
            port: std::sync::Arc::clone(&deps.port),
        },
        HashingProducerContractParams {
            seed: params.seed,
            generated_cases_per_operation: params.generated_cases_per_check,
        },
        HashingProducerContractPayload {
            regression_cases: Vec::new(),
        },
    )
    .map_err(|prod_err| HashingConsumerContractError {
        failed_check: HashingConsumerContractCheck::AcceptedFormCombinationSucceeds,
        operation: prod_err.operation,
        detail: prod_err.detail,
    })?;
    checked_consumer_tally(
        &mut cases_verified,
        producer_ok.cases_verified,
        HashingOperationKind::CommitMerkle,
    )?;

    let unaccepted_count = verify_unaccepted_descriptors_and_cross_slot_mismatches(deps)?;
    checked_consumer_tally(
        &mut cases_verified,
        unaccepted_count,
        HashingOperationKind::CommitMerkle,
    )?;

    let boundary_count = verify_declared_boundary_acceptance_and_refusal(&call_deps, deps)?;
    checked_consumer_tally(
        &mut cases_verified,
        boundary_count,
        HashingOperationKind::CommitMerkle,
    )?;

    let malformed_count =
        verify_malformed_corrupted_resume_and_single_use_recovery(&call_deps, deps, params)?;
    checked_consumer_tally(
        &mut cases_verified,
        malformed_count,
        HashingOperationKind::CommitMerkle,
    )?;

    if cases_verified == 0 {
        return Err(HashingConsumerContractError {
            failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("zero consumer contract checks executed"),
        });
    }

    Ok(HashingConsumerContractSuccessReturn { cases_verified })
}
