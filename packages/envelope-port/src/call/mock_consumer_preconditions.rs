//! Precondition, fixture-coverage, and persisted-regression replay helpers for [`super::run_envelope_consumer_contract`].

use crate::acceptance::{EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope};
use crate::declaration::EnvelopeIdentifier;
use crate::error::EnvelopeRefusalKind;

use super::interface::{
    EnvelopeCallInvocation, EnvelopeConsumerContractCheck, EnvelopeConsumerContractDeps,
    EnvelopeConsumerContractError, EnvelopeConsumerContractParams, EnvelopeConsumerContractPayload,
    EnvelopeConsumerRegressionCase, EnvelopeConsumerRegressionSample,
    MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
};
use super::mock_consumer_runner::{
    evaluate_negative_invocation_raw, evaluate_positive_consumer_fixture,
    into_consumer_negative_error,
};
use super::mock_runner_common::{find_missing_declared_bound_fixture, find_missing_required_plan};

pub(super) fn replay_consumer_regression(
    deps: &EnvelopeConsumerContractDeps,
    member: EnvelopeIdentifier,
    regression: EnvelopeConsumerRegressionCase,
) -> super::interface_contract::InternalConsumerCaseCountReturn {
    let check = regression.check;
    match regression.sample {
        EnvelopeConsumerRegressionSample::AcceptedStage(fixture) => {
            evaluate_positive_consumer_fixture(&deps.call_deps, member, check, fixture)
        }
        EnvelopeConsumerRegressionSample::UnselectedMember {
            unselected_identifier,
            plan_params,
            idempotency_key,
            invocation,
        } => {
            let mut narrowed = deps.call_deps.clone();
            narrowed.members.remove(&unselected_identifier);
            let expected_kind = Some(EnvelopeRefusalKind::UnselectedIdentifier);
            if let Some(failure) = evaluate_negative_invocation_raw(
                &narrowed,
                unselected_identifier,
                plan_params,
                idempotency_key,
                invocation,
                expected_kind,
            ) {
                return Err(into_consumer_negative_error(
                    check,
                    expected_kind,
                    None,
                    failure,
                ));
            }
            Ok(1)
        }
        EnvelopeConsumerRegressionSample::MismatchedOperation {
            plan_params,
            idempotency_key,
            input,
        } => {
            let expected_kind = Some(EnvelopeRefusalKind::ReceiptFormRefusal);
            if let Some(failure) = evaluate_negative_invocation_raw(
                &deps.call_deps,
                member,
                plan_params,
                idempotency_key,
                EnvelopeCallInvocation::Fresh(Box::new(input)),
                expected_kind,
            ) {
                return Err(into_consumer_negative_error(
                    check,
                    expected_kind,
                    None,
                    failure,
                ));
            }
            Ok(1)
        }
        EnvelopeConsumerRegressionSample::ResumeAttempt {
            plan_params,
            idempotency_key,
        } => {
            let expected_kind = Some(EnvelopeRefusalKind::ReceiptFormRefusal);
            if let Some(failure) = evaluate_negative_invocation_raw(
                &deps.call_deps,
                member,
                plan_params,
                idempotency_key,
                EnvelopeCallInvocation::ResumeByKey,
                expected_kind,
            ) {
                return Err(into_consumer_negative_error(
                    check,
                    expected_kind,
                    None,
                    failure,
                ));
            }
            Ok(1)
        }
        EnvelopeConsumerRegressionSample::UnacceptedDescriptor(case) => {
            let expected_kind = Some(EnvelopeRefusalKind::ReceiptFormRefusal);
            if let Some(failure) = evaluate_negative_invocation_raw(
                &deps.call_deps,
                member,
                case.plan_params,
                case.idempotency_key,
                EnvelopeCallInvocation::Fresh(Box::new(case.input)),
                expected_kind,
            ) {
                return Err(into_consumer_negative_error(
                    check,
                    expected_kind,
                    None,
                    failure,
                ));
            }
            Ok(1)
        }
        EnvelopeConsumerRegressionSample::MalformedInput(case) => {
            let expected_kind = None;
            if let Some(failure) = evaluate_negative_invocation_raw(
                &deps.call_deps,
                member,
                case.plan_params,
                case.idempotency_key,
                EnvelopeCallInvocation::Fresh(Box::new(case.input)),
                expected_kind,
            ) {
                return Err(into_consumer_negative_error(
                    check,
                    expected_kind,
                    None,
                    failure,
                ));
            }
            Ok(1)
        }
    }
}

pub(super) fn validate_consumer_preconditions(
    deps: &EnvelopeConsumerContractDeps,
    params: &EnvelopeConsumerContractParams,
    payload: &EnvelopeConsumerContractPayload,
) -> super::interface_contract::InternalConsumerPreconditionReturn {
    let member = params.declaration.identifier();
    if !deps.call_deps.members.contains_key(&member) {
        return Err(EnvelopeConsumerContractError::UnregisteredDeclarationMember { member });
    }
    if params.generated_cases_per_slot == 0
        || params.generated_cases_per_slot > MAX_GENERATED_CONTRACT_CASES_PER_CHECK
    {
        return Err(
            EnvelopeConsumerContractError::GeneratedCasesCountOutOfBounds {
                requested_cases: params.generated_cases_per_slot,
                max_cases: MAX_GENERATED_CONTRACT_CASES_PER_CHECK,
            },
        );
    }
    for reg in &payload.persisted_regressions {
        match &reg.sample {
            EnvelopeConsumerRegressionSample::AcceptedStage(fixture) => {
                accept_envelope(
                    &deps.acceptance_deps,
                    EnvelopeAcceptanceParams {
                        declaration: params.declaration.clone(),
                        plan_params: fixture.plan_params,
                    },
                    EnvelopeAcceptancePayload {
                        input_forms: fixture.input.input_forms(),
                    },
                )
                .map_err(|refusal| {
                    EnvelopeConsumerContractError::FixtureRejectedByAcceptance {
                        check: EnvelopeConsumerContractCheck::PersistedRegressionReplay,
                        refusal,
                    }
                })?;
            }
            EnvelopeConsumerRegressionSample::MalformedInput(malformed) => {
                accept_envelope(
                    &deps.acceptance_deps,
                    EnvelopeAcceptanceParams {
                        declaration: params.declaration.clone(),
                        plan_params: malformed.plan_params,
                    },
                    EnvelopeAcceptancePayload {
                        input_forms: malformed.input.input_forms(),
                    },
                )
                .map_err(|refusal| {
                    EnvelopeConsumerContractError::FixtureRejectedByAcceptance {
                        check: EnvelopeConsumerContractCheck::PersistedRegressionReplay,
                        refusal,
                    }
                })?;
            }
            EnvelopeConsumerRegressionSample::UnselectedMember { .. }
            | EnvelopeConsumerRegressionSample::MismatchedOperation { .. }
            | EnvelopeConsumerRegressionSample::ResumeAttempt { .. }
            | EnvelopeConsumerRegressionSample::UnacceptedDescriptor(_) => {}
        }
    }
    for fixture in &payload.accepted_stage_fixtures {
        accept_envelope(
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
            |refusal| EnvelopeConsumerContractError::FixtureRejectedByAcceptance {
                check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
                refusal,
            },
        )?;
    }
    if let Some(missing_plan_params) =
        find_missing_required_plan(&params.declaration, &payload.accepted_stage_fixtures)
    {
        return Err(EnvelopeConsumerContractError::MissingRequiredAcceptedPlan {
            member,
            missing_plan_params,
        });
    }
    if let Some(missing_bound) =
        find_missing_declared_bound_fixture(&params.declaration, &payload.accepted_stage_fixtures)
    {
        return Err(EnvelopeConsumerContractError::MissingDeclaredBoundFixture {
            member,
            slot: missing_bound.slot,
            expected_byte_length: missing_bound.expected_byte_length,
            material_kind: missing_bound.material_kind,
        });
    }
    Ok(())
}
