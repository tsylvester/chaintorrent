//! Reusable four-slot producer contract test runner [`run_envelope_producer_contract`] proving receipt-decoder, custody-class, witness-binding, and single-use commit-receipt conformance against [`crate::acceptance::accept_envelope`].

use std::cell::RefCell;

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::acceptance::{EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope};
use crate::declaration::{EnvelopeOperation, EnvelopeOutputForms, EnvelopeStagePlanParams};

use super::interface::{
    EnvelopeAcceptedStageFixture, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallParams,
    EnvelopeCallPayload, EnvelopeOutputConformanceFailure, EnvelopeProducerContractCheck,
    EnvelopeProducerContractDeps, EnvelopeProducerContractError, EnvelopeProducerContractParams,
    EnvelopeProducerContractPayload, EnvelopeProducerContractReturn,
    EnvelopeProducerContractSuccessReturn, EnvelopeProducerRegressionCase,
    MAX_CONTRACT_FUTURE_POLLS, MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
};
use super::mock_proptest_accepted::required_accepted_stage_plans;
use super::mock_proptest_strategies::arb_accepted_envelope_call_input_for_plan;
use super::mock_runner_common::{
    find_missing_declared_bound_fixture, find_missing_required_plan, poll_call_future_bounded,
    verify_emitted_output_conformance,
};

const PRODUCER_PROPTEST_SEED: [u8; 32] = [0x4D_u8; 32];

const fn producer_check_for_operation(
    operation: EnvelopeOperation,
) -> EnvelopeProducerContractCheck {
    match operation {
        EnvelopeOperation::GenerateKeys => EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
        EnvelopeOperation::VerifyPop => EnvelopeProducerContractCheck::VerifyPopWitnessBinding,
        EnvelopeOperation::Wrap => EnvelopeProducerContractCheck::WrapEnvelopeAndCommitReceipt,
        EnvelopeOperation::Unwrap => EnvelopeProducerContractCheck::UnwrapMaterialCustody,
    }
}

enum RecordedProducerTrialFailure {
    CallFutureDidNotResolve {
        operation: EnvelopeOperation,
    },
    AcceptedCallFailed {
        error: Box<crate::error::EnvelopeError>,
    },
    OutputOperationOrRoleMismatch {
        expected_operation: EnvelopeOperation,
        actual_operation: EnvelopeOperation,
        expected_role: crate::declaration::EnvelopeChannelRole,
        actual_role: crate::declaration::EnvelopeChannelRole,
    },
    ConformanceFailure {
        detail: EnvelopeOutputConformanceFailure,
    },
}

fn evaluate_single_producer_fixture(
    deps: &EnvelopeProducerContractDeps,
    member: crate::declaration::EnvelopeIdentifier,
    expected_output_forms: EnvelopeOutputForms,
    check: EnvelopeProducerContractCheck,
    fixture: EnvelopeAcceptedStageFixture,
) -> super::interface_contract::InternalProducerCaseCountReturn {
    let verify_snapshot = match &fixture.input {
        EnvelopeCallInput::VerifyPop(vp) => Some(vp.clone()),
        EnvelopeCallInput::GenerateKeys(_)
        | EnvelopeCallInput::Wrap(_)
        | EnvelopeCallInput::Unwrap(_) => None,
    };
    let plan_params = fixture.plan_params;
    let call_future = super::call_envelope(
        &deps.call_deps,
        EnvelopeCallParams {
            identifier: member,
            plan_params,
        },
        EnvelopeCallPayload {
            idempotency_key: fixture.idempotency_key,
            invocation: EnvelopeCallInvocation::Fresh(Box::new(fixture.input)),
        },
    );
    let Some(call_result) = poll_call_future_bounded(call_future) else {
        return Err(EnvelopeProducerContractError::CallFutureDidNotResolve {
            check,
            operation: plan_params.operation(),
            poll_limit: MAX_CONTRACT_FUTURE_POLLS,
        });
    };
    let output = match call_result {
        Ok(out) => out,
        Err(error) => {
            return Err(EnvelopeProducerContractError::AcceptedCallFailed {
                check,
                error: Box::new(error),
            });
        }
    };
    if output.operation() != expected_output_forms.operation()
        || output.channel_role() != expected_output_forms.channel_role()
    {
        return Err(
            EnvelopeProducerContractError::OutputOperationOrRoleMismatch {
                check,
                expected_operation: expected_output_forms.operation(),
                actual_operation: output.operation(),
                expected_role: expected_output_forms.channel_role(),
                actual_role: output.channel_role(),
            },
        );
    }
    if let Err(detail) = verify_emitted_output_conformance(
        expected_output_forms,
        plan_params,
        verify_snapshot.as_ref(),
        &output,
    ) {
        return Err(
            EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                check,
                minimized_regression: None,
                detail,
            },
        );
    }
    Ok(1)
}

fn run_seeded_producer_generate_keys_plan(
    deps: &EnvelopeProducerContractDeps,
    params: &EnvelopeProducerContractParams,
    plan_params: EnvelopeStagePlanParams,
) -> super::interface_contract::InternalProducerCaseCountReturn {
    let check = EnvelopeProducerContractCheck::GenerateKeysReceiptDecode;
    let member = params.declaration.identifier();
    let Ok(cases_usize) = usize::try_from(params.generated_cases_per_plan) else {
        return Err(EnvelopeProducerContractError::CounterOverflow { check });
    };
    let strategy = arb_accepted_envelope_call_input_for_plan(&params.declaration, plan_params);
    let idempotency_key = boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
        boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let config = Config {
        cases: params.generated_cases_per_plan,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &PRODUCER_PROPTEST_SEED),
    );
    let recorded_failure: RefCell<Option<RecordedProducerTrialFailure>> = RefCell::new(None);

    let run_result = runner.run(&strategy, |input| {
        let expected_output_forms = accept_envelope(
            &deps.acceptance_deps,
            EnvelopeAcceptanceParams {
                declaration: params.declaration.clone(),
                plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: input.input_forms(),
            },
        )
        .map_err(|refusal| TestCaseError::fail(refusal.to_string()))?;

        let fixture = EnvelopeAcceptedStageFixture {
            plan_params,
            idempotency_key,
            input,
        };
        match evaluate_single_producer_fixture(deps, member, expected_output_forms, check, fixture)
        {
            Ok(_) => Ok(()),
            Err(EnvelopeProducerContractError::CallFutureDidNotResolve { operation, .. }) => {
                *recorded_failure.borrow_mut() =
                    Some(RecordedProducerTrialFailure::CallFutureDidNotResolve { operation });
                Err(TestCaseError::fail("call_envelope future did not resolve"))
            }
            Err(EnvelopeProducerContractError::AcceptedCallFailed { error, .. }) => {
                let msg = error.to_string();
                *recorded_failure.borrow_mut() =
                    Some(RecordedProducerTrialFailure::AcceptedCallFailed { error });
                Err(TestCaseError::fail(msg))
            }
            Err(EnvelopeProducerContractError::OutputOperationOrRoleMismatch {
                expected_operation,
                actual_operation,
                expected_role,
                actual_role,
                ..
            }) => {
                *recorded_failure.borrow_mut() = Some(
                    RecordedProducerTrialFailure::OutputOperationOrRoleMismatch {
                        expected_operation,
                        actual_operation,
                        expected_role,
                        actual_role,
                    },
                );
                Err(TestCaseError::fail("output operation or role mismatch"))
            }
            Err(EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                detail, ..
            }) => {
                let msg = detail.to_string();
                *recorded_failure.borrow_mut() =
                    Some(RecordedProducerTrialFailure::ConformanceFailure { detail });
                Err(TestCaseError::fail(msg))
            }
            Err(
                other @ (EnvelopeProducerContractError::UnregisteredDeclarationMember { .. }
                | EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds { .. }
                | EnvelopeProducerContractError::MissingRequiredAcceptedPlan { .. }
                | EnvelopeProducerContractError::MissingDeclaredBoundFixture { .. }
                | EnvelopeProducerContractError::FixtureRejectedByAcceptance { .. }
                | EnvelopeProducerContractError::CounterOverflow { .. }),
            ) => Err(TestCaseError::fail(other.to_string())),
        }
    });

    match run_result {
        Ok(()) => Ok(cases_usize),
        Err(TestError::Fail(_reason, minimal_input)) => {
            let minimized = Box::new(EnvelopeProducerRegressionCase {
                check,
                fixture: EnvelopeAcceptedStageFixture {
                    plan_params,
                    idempotency_key,
                    input: minimal_input,
                },
            });
            match recorded_failure.into_inner() {
                Some(RecordedProducerTrialFailure::CallFutureDidNotResolve { operation }) => {
                    Err(EnvelopeProducerContractError::CallFutureDidNotResolve {
                        check,
                        operation,
                        poll_limit: MAX_CONTRACT_FUTURE_POLLS,
                    })
                }
                Some(RecordedProducerTrialFailure::AcceptedCallFailed { error }) => {
                    Err(EnvelopeProducerContractError::AcceptedCallFailed { check, error })
                }
                Some(RecordedProducerTrialFailure::OutputOperationOrRoleMismatch {
                    expected_operation,
                    actual_operation,
                    expected_role,
                    actual_role,
                }) => Err(
                    EnvelopeProducerContractError::OutputOperationOrRoleMismatch {
                        check,
                        expected_operation,
                        actual_operation,
                        expected_role,
                        actual_role,
                    },
                ),
                Some(RecordedProducerTrialFailure::ConformanceFailure { detail }) => Err(
                    EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode {
                        check,
                        minimized_regression: Some(minimized),
                        detail,
                    },
                ),
                None => Err(EnvelopeProducerContractError::CounterOverflow { check }),
            }
        }
        Err(TestError::Abort(_reason)) => {
            Err(EnvelopeProducerContractError::CounterOverflow { check })
        }
    }
}

/// Executes persisted-regression replay, complete accepted-plan and declared-bound fixture verification, and seeded `proptest` `GenerateKeys` verification against [`crate::acceptance::accept_envelope`] and owning product `decode_receipt` / `expose_for_custody` checks (`CR-04`, `IW-05`).
pub fn run_envelope_producer_contract(
    deps: &EnvelopeProducerContractDeps,
    params: EnvelopeProducerContractParams,
    payload: EnvelopeProducerContractPayload,
) -> EnvelopeProducerContractReturn {
    let member = params.declaration.identifier();
    if !deps.call_deps.members.contains_key(&member) {
        return Err(EnvelopeProducerContractError::UnregisteredDeclarationMember { member });
    }
    if params.generated_cases_per_plan == 0
        || params.generated_cases_per_plan > MAX_GENERATED_CONTRACT_CASES_PER_CHECK
    {
        return Err(
            EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: params.generated_cases_per_plan,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            },
        );
    }

    let mut regression_outputs: Vec<EnvelopeOutputForms> =
        Vec::with_capacity(payload.persisted_regressions.len());
    for reg in &payload.persisted_regressions {
        let out_forms = accept_envelope(
            &deps.acceptance_deps,
            EnvelopeAcceptanceParams {
                declaration: params.declaration.clone(),
                plan_params: reg.fixture.plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: reg.fixture.input.input_forms(),
            },
        )
        .map_err(
            |refusal| EnvelopeProducerContractError::FixtureRejectedByAcceptance {
                check: EnvelopeProducerContractCheck::PersistedRegressionReplay,
                refusal,
            },
        )?;
        regression_outputs.push(out_forms);
    }

    let mut fixture_outputs: Vec<EnvelopeOutputForms> =
        Vec::with_capacity(payload.accepted_stage_fixtures.len());
    for fixture in &payload.accepted_stage_fixtures {
        let out_forms = accept_envelope(
            &deps.acceptance_deps,
            EnvelopeAcceptanceParams {
                declaration: params.declaration.clone(),
                plan_params: fixture.plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: fixture.input.input_forms(),
            },
        )
        .map_err(
            |refusal| EnvelopeProducerContractError::FixtureRejectedByAcceptance {
                check: EnvelopeProducerContractCheck::AcceptedFixtureCoverage,
                refusal,
            },
        )?;
        fixture_outputs.push(out_forms);
    }

    if let Some(missing_plan_params) =
        find_missing_required_plan(&params.declaration, &payload.accepted_stage_fixtures)
    {
        return Err(EnvelopeProducerContractError::MissingRequiredAcceptedPlan {
            member,
            missing_plan_params,
        });
    }
    if let Some(missing_bound) =
        find_missing_declared_bound_fixture(&params.declaration, &payload.accepted_stage_fixtures)
    {
        return Err(EnvelopeProducerContractError::MissingDeclaredBoundFixture {
            member,
            slot: missing_bound.slot,
            expected_byte_length: missing_bound.expected_byte_length,
            material_kind: missing_bound.material_kind,
        });
    }

    let mut verified_cases_count: usize = 0;

    for (reg, expected_forms) in payload
        .persisted_regressions
        .into_iter()
        .zip(regression_outputs)
    {
        let added =
            evaluate_single_producer_fixture(deps, member, expected_forms, reg.check, reg.fixture)?;
        verified_cases_count = verified_cases_count.checked_add(added).ok_or(
            EnvelopeProducerContractError::CounterOverflow {
                check: EnvelopeProducerContractCheck::PersistedRegressionReplay,
            },
        )?;
    }

    for (fixture, expected_forms) in payload
        .accepted_stage_fixtures
        .into_iter()
        .zip(fixture_outputs)
    {
        let check = producer_check_for_operation(fixture.plan_params.operation());
        let added = evaluate_single_producer_fixture(deps, member, expected_forms, check, fixture)?;
        verified_cases_count = verified_cases_count
            .checked_add(added)
            .ok_or(EnvelopeProducerContractError::CounterOverflow { check })?;
    }

    for plan_params in required_accepted_stage_plans(&params.declaration) {
        if plan_params.operation() == EnvelopeOperation::GenerateKeys {
            let added = run_seeded_producer_generate_keys_plan(deps, &params, plan_params)?;
            verified_cases_count = verified_cases_count.checked_add(added).ok_or(
                EnvelopeProducerContractError::CounterOverflow {
                    check: EnvelopeProducerContractCheck::GenerateKeysReceiptDecode,
                },
            )?;
        }
    }

    Ok(EnvelopeProducerContractSuccessReturn {
        member,
        verified_checks_count: EnvelopeProducerContractCheck::ALL.len(),
        verified_cases_count,
    })
}
