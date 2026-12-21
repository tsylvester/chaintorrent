//! Reusable four-slot consumer-contract runner [`run_custody_consumer_contract_impl`] verifying accepted forms, unaccepted descriptors, boundary thresholds, malformed encodings, and unconsumed wrapper recovery for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};

use crate::declaration::{CustodyOperationKind, DeviceRole};
use crate::error::CustodyDisposition;
use crate::port::{CustodyFamilyOutput, CustodyInvocationEnvelope};

use super::call_custody;
use super::contract_consumer_boundary::{BoundaryCheckContext, run_boundary_threshold_checks};
use super::contract_consumer_cases::build_unaccepted_descriptor_cases;
use super::contract_consumer_malformed::build_malformed_and_mismatch_cases;
use super::contract_lifecycle::{ActiveRoleCustodyState, DistinctStageKeyGenerator, LifecycleStep};
use super::contract_lifecycle_builders::build_stateful_step_input;
use super::contract_samples::new_seeded_runner;
use super::contract_traits::{
    checked_increment_u32, empty_unconsumed, plan_params_for_declaration,
};
use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractDeps,
    CustodyConsumerContractError, CustodyConsumerContractFuture, CustodyConsumerContractParams,
    CustodyConsumerContractPayload, CustodyConsumerContractSuccessReturn,
    CustodyConsumerFailureSummary, CustodyConsumerSampleCase, MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
    MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};

pub(super) async fn execute_consumer_case(
    call_deps: &CustodyCallDeps,
    case: CustodyConsumerSampleCase,
) -> Result<Option<CustodyFamilyOutput>, CustodyConsumerContractError> {
    let summary = CustodyConsumerFailureSummary {
        check: case.check,
        identifier: case.params.identifier,
        operation_kind: case.params.plan_params.operation_kind(),
        device_role: case.params.plan_params.device_role(),
        case_index: case.case_index,
    };
    let outcome = call_custody(call_deps, case.params, case.payload).await;
    match case.expectation {
        CustodyConsumerCaseExpectation::AcceptValid => match outcome {
            Ok(output) => Ok(Some(output)),
            Err(source) => {
                Err(CustodyConsumerContractError::AcceptedCaseFailed { summary, source })
            }
        },
        CustodyConsumerCaseExpectation::RefuseWithValueDisposition => match outcome {
            Ok(output) => Err(CustodyConsumerContractError::RefusalCaseSucceeded {
                summary,
                unexpected_operation: output.operation_kind(),
            }),
            Err(err) => {
                let actual_disposition = err.disposition();
                if actual_disposition != CustodyDisposition::ValueRefusal {
                    return Err(CustodyConsumerContractError::UnexpectedFailureDisposition {
                        summary,
                        actual_disposition,
                        source: err,
                    });
                }
                let actual_inputs = err.into_unconsumed_inputs();
                if actual_inputs != case.expected_unconsumed_inputs {
                    return Err(CustodyConsumerContractError::UnconsumedInputsMismatch {
                        summary,
                        expected_inputs: Box::new(case.expected_unconsumed_inputs),
                        actual_inputs: Box::new(actual_inputs),
                    });
                }
                Ok(None)
            }
        },
    }
}

pub(super) fn run_custody_consumer_contract_impl<'a>(
    deps: &'a CustodyConsumerContractDeps,
    params: CustodyConsumerContractParams,
    payload: CustodyConsumerContractPayload,
) -> CustodyConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT
            || params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT
        {
            return Err(CustodyConsumerContractError::SampleCountOutOfBounds {
                actual_count: params.sample_count,
                min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
                max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
            });
        }

        let Some(member) = deps.call_deps.members.get(&params.identifier) else {
            return Err(CustodyConsumerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        };
        if member.declaration.identifier() != params.identifier {
            return Err(CustodyConsumerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        }
        let declaration = member.declaration.clone();

        let reserved_keys: BTreeSet<StageIdempotencyKey> = payload
            .regression_cases
            .iter()
            .chain(payload.supplemental_cases.iter())
            .map(|c| c.payload.idempotency_key)
            .collect();
        let mut key_gen = DistinctStageKeyGenerator::new(params.seed, reserved_keys);

        let mut replayed_regression_count = 0_u32;
        let mut supplemental_case_count = 0_u32;
        let mut accepted_case_count = 0_u32;
        let mut refused_descriptor_count = 0_u32;
        let mut malformed_refusal_count = 0_u32;

        for case in payload.regression_cases {
            let _output = execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut replayed_regression_count);
        }

        for case in payload.supplemental_cases {
            let _output = execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut supplemental_case_count);
        }

        let mut runner = new_seeded_runner(params.seed);
        let roles: Vec<DeviceRole> = declaration
            .supported_device_roles()
            .iter()
            .copied()
            .collect();
        let mut step = 0_usize;

        for pass_index in 0..params.sample_count {
            let pass_offset = usize::try_from(pass_index).unwrap_or(0_usize);
            for &role in &roles {
                let mut state = ActiveRoleCustodyState::default();
                for lifecycle_step in LifecycleStep::ORDER {
                    let op = lifecycle_step.operation_kind();
                    if !declaration.supported_operations().contains(&op) {
                        continue;
                    }
                    if role == DeviceRole::Reader && op.requires_root_role() {
                        continue;
                    }
                    if lifecycle_step == LifecycleStep::PreRecoveryPurge
                        && (role != DeviceRole::Root
                            || !declaration
                                .supported_operations()
                                .contains(&CustodyOperationKind::RecoverRootFromHolderSeed)
                            || !state.has_active_custody())
                    {
                        continue;
                    }
                    let Some(plan_params) = plan_params_for_declaration(&declaration, op, role)
                    else {
                        continue;
                    };
                    let sample_step = step.saturating_add(pass_offset);
                    let Some((input, pending_ctx)) = build_stateful_step_input(
                        &declaration,
                        plan_params,
                        lifecycle_step,
                        &state,
                        sample_step,
                        &mut runner,
                    ) else {
                        continue;
                    };
                    let case = CustodyConsumerSampleCase {
                        case_index: pass_index,
                        check: CustodyConsumerContractCheck::AcceptedInputSucceeds,
                        expectation: CustodyConsumerCaseExpectation::AcceptValid,
                        params: CustodyCallParams {
                            identifier: params.identifier,
                            plan_params,
                        },
                        payload: CustodyCallPayload {
                            idempotency_key: key_gen.next_key(IdempotencyScopeKind::StageExecution),
                            envelope: CustodyInvocationEnvelope::Fresh(Box::new(input)),
                        },
                        expected_unconsumed_inputs: empty_unconsumed(),
                    };
                    if let Some(output) = execute_consumer_case(&deps.call_deps, case).await? {
                        state.record_output(&output, pending_ctx);
                    }
                    checked_increment_u32(&mut accepted_case_count);
                    step = step.saturating_add(1_usize);
                }
            }
        }

        let unaccepted_cases = build_unaccepted_descriptor_cases(
            &declaration,
            params.identifier,
            params.seed,
            &mut runner,
            &mut key_gen,
        );
        for case in unaccepted_cases {
            let _output = execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut refused_descriptor_count);
        }

        let boundary_check_count = run_boundary_threshold_checks(
            BoundaryCheckContext {
                call_deps: &deps.call_deps,
                declaration: &declaration,
                identifier: params.identifier,
                seed: params.seed,
            },
            &mut runner,
            &mut key_gen,
        )
        .await?;

        let malformed_cases = build_malformed_and_mismatch_cases(
            &declaration,
            params.identifier,
            params.seed,
            params.sample_count,
            &mut runner,
            &mut key_gen,
        );
        for case in malformed_cases {
            let _output = execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut malformed_refusal_count);
        }

        Ok(CustodyConsumerContractSuccessReturn {
            replayed_regression_count,
            supplemental_case_count,
            accepted_case_count,
            refused_descriptor_count,
            boundary_check_count,
            malformed_refusal_count,
        })
    })
}
