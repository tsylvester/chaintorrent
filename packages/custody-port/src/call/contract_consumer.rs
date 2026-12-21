//! Reusable four-slot consumer-contract runner [`run_custody_consumer_contract_impl`] verifying accepted forms, unaccepted descriptors, boundary thresholds, malformed encodings, and unconsumed wrapper recovery for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{CustodyOperationKind, DeviceRole};
use crate::error::CustodyDisposition;
use crate::port::CustodyInvocationEnvelope;

use super::call_custody;
use super::contract_consumer_boundary::build_boundary_threshold_cases;
use super::contract_consumer_cases::build_unaccepted_descriptor_cases;
use super::contract_consumer_malformed::build_malformed_and_mismatch_cases;
use super::contract_samples::{build_valid_fresh_input, new_seeded_runner};
use super::contract_traits::{
    checked_increment_u32, deterministic_stage_key, empty_unconsumed, plan_params_for_declaration,
};
use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractDeps,
    CustodyConsumerContractError, CustodyConsumerContractFuture, CustodyConsumerContractParams,
    CustodyConsumerContractPayload, CustodyConsumerContractSuccessReturn,
    CustodyConsumerFailureSummary, CustodyConsumerSampleCase, MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
    MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};

const CONSUMER_LIFECYCLE_ORDER: [CustodyOperationKind; 9] = [
    CustodyOperationKind::ProvisionRootAuthority,
    CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
    CustodyOperationKind::StoreErasedRzIssuanceSecret,
    CustodyOperationKind::PersistEntitlementEnvelope,
    CustodyOperationKind::ReadCustodiedMaterial,
    CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
    CustodyOperationKind::FinalizeVerifiedUpgrade,
    CustodyOperationKind::RecoverRootFromHolderSeed,
    CustodyOperationKind::PurgeRevokedDeviceCustody,
];

async fn execute_consumer_case(
    call_deps: &CustodyCallDeps,
    case: CustodyConsumerSampleCase,
) -> Result<(), CustodyConsumerContractError> {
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
            Ok(_) => Ok(()),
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
                Ok(())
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

        let mut replayed_regression_count = 0_u32;
        let mut supplemental_case_count = 0_u32;
        let mut accepted_case_count = 0_u32;
        let mut refused_descriptor_count = 0_u32;
        let mut boundary_check_count = 0_u32;
        let mut malformed_refusal_count = 0_u32;

        for case in payload.regression_cases {
            execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut replayed_regression_count);
        }

        for case in payload.supplemental_cases {
            execute_consumer_case(&deps.call_deps, case).await?;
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
            for &role in &roles {
                for op in CONSUMER_LIFECYCLE_ORDER {
                    if !declaration.supported_operations().contains(&op) {
                        continue;
                    }
                    if role == DeviceRole::Reader && op.requires_root_role() {
                        continue;
                    }
                    let Some(plan_params) = plan_params_for_declaration(&declaration, op, role)
                    else {
                        continue;
                    };
                    let Some(input) =
                        build_valid_fresh_input(&declaration, plan_params, step, &mut runner)
                    else {
                        continue;
                    };
                    let step_u64 = u64::try_from(step).unwrap_or(0_u64).saturating_add(1_u64);
                    let case = CustodyConsumerSampleCase {
                        case_index: pass_index,
                        check: CustodyConsumerContractCheck::AcceptedInputSucceeds,
                        expectation: CustodyConsumerCaseExpectation::AcceptValid,
                        params: CustodyCallParams {
                            identifier: params.identifier,
                            plan_params,
                        },
                        payload: CustodyCallPayload {
                            idempotency_key: deterministic_stage_key(
                                params.seed,
                                step_u64,
                                IdempotencyScopeKind::StageExecution,
                            ),
                            envelope: CustodyInvocationEnvelope::Fresh(Box::new(input)),
                        },
                        expected_unconsumed_inputs: empty_unconsumed(),
                    };
                    execute_consumer_case(&deps.call_deps, case).await?;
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
        );
        for case in unaccepted_cases {
            execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut refused_descriptor_count);
        }

        let boundary_cases = build_boundary_threshold_cases(
            &declaration,
            params.identifier,
            params.seed,
            &mut runner,
        );
        for case in boundary_cases {
            execute_consumer_case(&deps.call_deps, case).await?;
            checked_increment_u32(&mut boundary_check_count);
        }

        let malformed_cases = build_malformed_and_mismatch_cases(
            &declaration,
            params.identifier,
            params.seed,
            params.sample_count,
            &mut runner,
        );
        for case in malformed_cases {
            execute_consumer_case(&deps.call_deps, case).await?;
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
