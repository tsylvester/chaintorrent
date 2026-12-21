//! Reusable four-slot producer-contract runner [`run_custody_producer_contract_impl`] verifying output forms, blob header wire round-trips, protocol-product receipt decoding, and custody-protected material class for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, StageIdempotencyKey,
};

use crate::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload, accept_custody,
};
use crate::declaration::{
    CustodyMemberDeclaration, CustodyOperationKind, CustodyOutputFormDescriptor, DeviceRole,
};
use crate::port::{
    CustodyFamilyOutput, CustodyInputFormProjectionParams, CustodyInvocationEnvelope,
    CustodyOutputFormProjectionParams,
};

use super::call_custody;
use super::contract_lifecycle::{ActiveRoleCustodyState, DistinctStageKeyGenerator, LifecycleStep};
use super::contract_lifecycle_builders::build_stateful_step_input;
use super::contract_producer_verify::{failure_summary, verify_output_products_and_custody};
use super::contract_samples::new_seeded_runner;
use super::contract_traits::{checked_increment_u32, plan_params_for_declaration};
use super::dispatch_mapping::extract_acceptance_observations;
use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyProducerContractCheck, CustodyProducerContractDeps, CustodyProducerContractError,
    CustodyProducerContractFuture, CustodyProducerContractParams, CustodyProducerContractPayload,
    CustodyProducerContractSuccessReturn, CustodyProducerSampleCase,
    MAX_CUSTODY_CONTRACT_SAMPLE_COUNT, MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};

async fn execute_and_verify_producer_case(
    call_deps: &CustodyCallDeps,
    declaration: &CustodyMemberDeclaration,
    case: CustodyProducerSampleCase,
) -> Result<CustodyFamilyOutput, CustodyProducerContractError> {
    let identifier = case.params.identifier;
    let plan = case.params.plan_params;
    let case_index = case.case_index;

    let expected_output_form: Option<CustodyOutputFormDescriptor> = match &case.payload.envelope {
        CustodyInvocationEnvelope::Fresh(input) => {
            if let Ok(input_form) =
                input.project_input_form(CustodyInputFormProjectionParams { plan_params: plan })
            {
                let obs = extract_acceptance_observations(input);
                let observed_key_scope =
                    plan.execution_scope()
                        .map(|_: ExecutionIdempotencyScopeKind| {
                            case.payload.idempotency_key.scope_kind()
                        });
                let accepted = accept_custody(
                    &CustodyAcceptanceDeps,
                    CustodyAcceptanceParams {
                        declaration: declaration.clone(),
                        plan_params: plan,
                    },
                    CustodyAcceptancePayload {
                        input_form,
                        observed_key_scope,
                        secret_slot_forms: obs.secret_slot_forms,
                        single_use_issuance_form: obs.single_use_issuance_form,
                        envelope_secret_key_forms: obs.envelope_secret_key_forms,
                    },
                )
                .map_err(|refusal| CustodyProducerContractError::Acceptance(Box::new(refusal)))?;
                Some(accepted)
            } else {
                None
            }
        }
        CustodyInvocationEnvelope::ResumeByKey => None,
    };

    let output = call_custody(call_deps, case.params, case.payload)
        .await
        .map_err(|err| CustodyProducerContractError::Call {
            summary: failure_summary(
                CustodyProducerContractCheck::EmittedFormMatchesAcceptance,
                identifier,
                plan,
                case_index,
            ),
            source: err,
        })?;

    if let Some(expected_form) = expected_output_form {
        let actual_form = output
            .project_output_form(CustodyOutputFormProjectionParams { plan_params: plan })
            .map_err(|_| CustodyProducerContractError::OutputFormMismatch {
                summary: failure_summary(
                    CustodyProducerContractCheck::EmittedFormMatchesAcceptance,
                    identifier,
                    plan,
                    case_index,
                ),
                expected_form: Box::new(expected_form.clone()),
                actual_form: Box::new(expected_form.clone()),
            })?;
        if actual_form != expected_form {
            return Err(CustodyProducerContractError::OutputFormMismatch {
                summary: failure_summary(
                    CustodyProducerContractCheck::EmittedFormMatchesAcceptance,
                    identifier,
                    plan,
                    case_index,
                ),
                expected_form: Box::new(expected_form),
                actual_form: Box::new(actual_form),
            });
        }
    }

    verify_output_products_and_custody(&output, identifier, plan, case_index)?;
    Ok(output)
}

pub(super) fn run_custody_producer_contract_impl<'a>(
    deps: &'a CustodyProducerContractDeps,
    params: CustodyProducerContractParams,
    payload: CustodyProducerContractPayload,
) -> CustodyProducerContractFuture<'a> {
    Box::pin(async move {
        if params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT
            || params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT
        {
            return Err(CustodyProducerContractError::SampleCountOutOfBounds {
                actual_count: params.sample_count,
                min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
                max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
            });
        }

        let Some(member) = deps.call_deps.members.get(&params.identifier) else {
            return Err(CustodyProducerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        };
        if member.declaration.identifier() != params.identifier {
            return Err(CustodyProducerContractError::UnregisteredMember {
                identifier: params.identifier,
            });
        }
        let declaration = member.declaration.clone();

        let reserved_keys: BTreeSet<StageIdempotencyKey> = payload
            .regression_cases
            .iter()
            .chain(payload.supplemental_valid_cases.iter())
            .map(|c| c.payload.idempotency_key)
            .collect();
        let mut key_gen = DistinctStageKeyGenerator::new(params.seed, reserved_keys);

        let mut replayed_regression_count = 0_u32;
        let mut supplemental_case_count = 0_u32;
        let mut generated_sample_count = 0_u32;
        let mut verified_output_count = 0_u32;

        for case in payload.regression_cases {
            let _output =
                execute_and_verify_producer_case(&deps.call_deps, &declaration, case).await?;
            checked_increment_u32(&mut replayed_regression_count);
            checked_increment_u32(&mut verified_output_count);
        }

        for case in payload.supplemental_valid_cases {
            let _output =
                execute_and_verify_producer_case(&deps.call_deps, &declaration, case).await?;
            checked_increment_u32(&mut supplemental_case_count);
            checked_increment_u32(&mut verified_output_count);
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
                    let case = CustodyProducerSampleCase {
                        case_index: pass_index,
                        params: CustodyCallParams {
                            identifier: params.identifier,
                            plan_params,
                        },
                        payload: CustodyCallPayload {
                            idempotency_key: key_gen.next_key(IdempotencyScopeKind::StageExecution),
                            envelope: CustodyInvocationEnvelope::Fresh(Box::new(input)),
                        },
                    };
                    let output =
                        execute_and_verify_producer_case(&deps.call_deps, &declaration, case)
                            .await?;
                    state.record_output(&output, pending_ctx);
                    checked_increment_u32(&mut generated_sample_count);
                    checked_increment_u32(&mut verified_output_count);
                    step = step.saturating_add(1_usize);
                }
            }
        }

        Ok(CustodyProducerContractSuccessReturn {
            replayed_regression_count,
            supplemental_case_count,
            generated_sample_count,
            verified_output_count,
        })
    })
}
