//! Reusable `test-support` producer-contract and consumer-contract runners (`run_first_finder_stage_producer_contract` and `run_first_finder_stage_consumer_contract`) for [`super`].

use std::collections::BTreeSet;

use crate::acceptance::{
    FirstFinderStageAcceptanceParams, FirstFinderStageCollaboratorSet,
    FirstFinderStageFinalityWiring, admit_first_finder_stage_composition,
};
use crate::declaration::{
    FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration, FirstFinderStageOutputForm,
};
use crate::error::{FirstFinderStageDisposition, FirstFinderStageRefusalDetail};
use crate::port::{
    FirstFinderStageInvocationKind, FirstFinderStagePortParams,
    FirstFinderStagePortParamsConstructorParams,
};

use super::contract_checks::{
    extract_admitted_release_set, project_expected_unconsumed_summary, validate_case_batch_bounds,
    verify_emitted_output_conformance, verify_payload_matches_input_forms,
    verify_single_use_recovery,
};
use super::dispatch::call_first_finder_stage;
use super::interface::FirstFinderStageCallParams;
use super::interface_contract::{
    FirstFinderStageConsumerContractFn, FirstFinderStageConsumerContractFuture,
    FirstFinderStageConsumerContractParams, FirstFinderStageConsumerContractPayload,
    FirstFinderStageConsumerContractReport, FirstFinderStageContractDeps,
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageProducerContractCase, FirstFinderStageProducerContractFn,
    FirstFinderStageProducerContractFuture, FirstFinderStageProducerContractParams,
    FirstFinderStageProducerContractPayload, FirstFinderStageProducerContractReport,
};

struct AcceptedCaseVerification {
    output_form: FirstFinderStageOutputForm,
    invocation_kind: FirstFinderStageInvocationKind,
}

struct AcceptedCaseRunnerContext<'a> {
    call_deps: &'a super::interface::FirstFinderStageCallDeps,
    identifier: FirstFinderStageIdentifier,
    declaration: &'a FirstFinderStageMemberDeclaration,
    collaborators: &'a FirstFinderStageCollaboratorSet,
    finality_wiring: FirstFinderStageFinalityWiring,
    section: FirstFinderStageContractSection,
}

async fn execute_accepted_case(
    ctx: &AcceptedCaseRunnerContext<'_>,
    case_index: usize,
    case: FirstFinderStageProducerContractCase,
) -> Result<AcceptedCaseVerification, FirstFinderStageContractViolation> {
    let port_params =
        FirstFinderStagePortParams::try_new(FirstFinderStagePortParamsConstructorParams {
            plan_parameters: case.plan_parameters,
            target_phase: case.target_phase,
            lifecycle_action: case.lifecycle_action,
        })
        .map_err(
            |error| FirstFinderStageContractViolation::InvalidPortParams {
                section: ctx.section,
                case_index,
                error: Box::new(error),
            },
        )?;

    let accepted = admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
        declaration: ctx.declaration,
        plan_parameters: case.plan_parameters,
        input_forms: case.input_forms,
        collaborators: ctx.collaborators.clone(),
        finality_wiring: ctx.finality_wiring,
    })
    .map_err(
        |refusal| FirstFinderStageContractViolation::AcceptedCaseRefused {
            section: ctx.section,
            case_index,
            refusal: Box::new(refusal),
        },
    )?;

    verify_payload_matches_input_forms(ctx.section, case_index, &case.input_forms, &case.payload)?;

    let invocation_kind = case.payload.invocation_kind();
    let admitted_release_set = extract_admitted_release_set(&case.payload);

    let output = call_first_finder_stage(
        ctx.call_deps,
        FirstFinderStageCallParams {
            identifier: ctx.identifier,
            port_params,
        },
        case.payload,
    )
    .await
    .map_err(
        |error| FirstFinderStageContractViolation::AcceptedInvocationFailed {
            section: ctx.section,
            case_index,
            disposition: error.disposition(),
            phase: error.phase(),
            failed_capability: error.failed_capability(),
            cause_kind: error.cause_kind(),
        },
    )?;

    let output_form = verify_emitted_output_conformance(
        ctx.section,
        case_index,
        &accepted,
        admitted_release_set.as_ref(),
        &output,
    )?;

    Ok(AcceptedCaseVerification {
        output_form,
        invocation_kind,
    })
}

/// Reusable producer-contract runner proving emitted output form agreement and owning product receipt-decoder conformance strictly through [`call_first_finder_stage`] (`FF-01` to `FF-09`, `CR-05`).
pub fn run_first_finder_stage_producer_contract<'a>(
    deps: &'a FirstFinderStageContractDeps<'a>,
    params: FirstFinderStageProducerContractParams<'a>,
    payload: FirstFinderStageProducerContractPayload,
) -> FirstFinderStageProducerContractFuture<'a> {
    Box::pin(async move {
        let section = FirstFinderStageContractSection::ProducerAccepted;
        validate_case_batch_bounds(section, payload.cases.len())?;

        let ctx = AcceptedCaseRunnerContext {
            call_deps: deps.call_deps,
            identifier: params.identifier,
            declaration: params.declaration,
            collaborators: &params.collaborators,
            finality_wiring: params.finality_wiring,
            section,
        };

        let mut verified_case_count = 0_usize;
        let mut verified_output_forms = BTreeSet::new();
        let mut verified_invocation_kinds = BTreeSet::new();

        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let verified = execute_accepted_case(&ctx, case_index, case).await?;
            verified_case_count = verified_case_count.saturating_add(1_usize);
            verified_output_forms.insert(verified.output_form);
            verified_invocation_kinds.insert(verified.invocation_kind);
        }

        Ok(FirstFinderStageProducerContractReport {
            identifier: params.identifier,
            verified_case_count,
            verified_output_forms,
            verified_invocation_kinds,
        })
    })
}

const _: FirstFinderStageProducerContractFn = run_first_finder_stage_producer_contract;

/// Reusable consumer-contract runner proving accepted-form conformance, unaccepted-form refusals, declared-bound acceptance vs just-outside-bound refusal, malformed-value `ValueRefusal`, and lossless single-use move recovery strictly through [`call_first_finder_stage`] (`FF-01` to `FF-09`, `CR-05`).
pub fn run_first_finder_stage_consumer_contract<'a>(
    deps: &'a FirstFinderStageContractDeps<'a>,
    params: FirstFinderStageConsumerContractParams<'a>,
    payload: FirstFinderStageConsumerContractPayload,
) -> FirstFinderStageConsumerContractFuture<'a> {
    Box::pin(async move {
        validate_case_batch_bounds(
            FirstFinderStageContractSection::ConsumerAccepted,
            payload.accepted_cases.len(),
        )?;
        validate_case_batch_bounds(
            FirstFinderStageContractSection::ConsumerUnaccepted,
            payload.unaccepted_form_cases.len(),
        )?;
        validate_case_batch_bounds(
            FirstFinderStageContractSection::ConsumerBoundPairs,
            payload.boundary_bound_cases.len(),
        )?;
        validate_case_batch_bounds(
            FirstFinderStageContractSection::ConsumerMalformed,
            payload.malformed_value_cases.len(),
        )?;

        let accepted_ctx = AcceptedCaseRunnerContext {
            call_deps: deps.call_deps,
            identifier: params.identifier,
            declaration: params.declaration,
            collaborators: &params.collaborators,
            finality_wiring: params.finality_wiring,
            section: FirstFinderStageContractSection::ConsumerAccepted,
        };

        let mut verified_accepted_count = 0_usize;
        for (case_index, case) in payload.accepted_cases.into_iter().enumerate() {
            let _verified = execute_accepted_case(&accepted_ctx, case_index, case).await?;
            verified_accepted_count = verified_accepted_count.saturating_add(1_usize);
        }

        let mut verified_unaccepted_count = 0_usize;
        let mut verified_runtime_unaccepted_count = 0_usize;
        let mut verified_single_use_recovery_count = 0_usize;

        for (case_index, case) in payload.unaccepted_form_cases.into_iter().enumerate() {
            let admission =
                admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
                    declaration: params.declaration,
                    plan_parameters: case.plan_parameters,
                    input_forms: case.input_forms,
                    collaborators: case
                        .collaborators_override
                        .unwrap_or_else(|| params.collaborators.clone()),
                    finality_wiring: case
                        .finality_wiring_override
                        .unwrap_or(params.finality_wiring),
                });
            if admission.is_ok() {
                return Err(FirstFinderStageContractViolation::UnacceptedFormAdmitted {
                    case_index,
                });
            }
            verified_unaccepted_count = verified_unaccepted_count.saturating_add(1_usize);

            if let Some(invocation) = case.runtime_invocation {
                let port_params = FirstFinderStagePortParams::try_new(
                    FirstFinderStagePortParamsConstructorParams {
                        plan_parameters: case.plan_parameters,
                        target_phase: invocation.target_phase,
                        lifecycle_action: invocation.lifecycle_action,
                    },
                )
                .map_err(|error| {
                    FirstFinderStageContractViolation::InvalidPortParams {
                        section: FirstFinderStageContractSection::ConsumerUnaccepted,
                        case_index,
                        error: Box::new(error),
                    }
                })?;
                let expected_summary = project_expected_unconsumed_summary(&invocation.payload);
                match call_first_finder_stage(
                    deps.call_deps,
                    FirstFinderStageCallParams {
                        identifier: params.identifier,
                        port_params,
                    },
                    invocation.payload,
                )
                .await
                {
                    Ok(output) => {
                        return Err(
                            FirstFinderStageContractViolation::UnacceptedRuntimeSucceeded {
                                case_index,
                                output_kind: output.kind(),
                            },
                        );
                    }
                    Err(error) => {
                        if error.disposition() != FirstFinderStageDisposition::ValueRefusal {
                            return Err(
                                FirstFinderStageContractViolation::UnacceptedRuntimeWrongDisposition {
                                    case_index,
                                    actual_disposition: error.disposition(),
                                },
                            );
                        }
                        let is_receipt_form_refusal = matches!(
                            error.refusal_detail(),
                            Some(FirstFinderStageRefusalDetail::ReceiptFormRefusal(_))
                        );
                        if !is_receipt_form_refusal {
                            return Err(
                                FirstFinderStageContractViolation::UnacceptedRuntimeNotReceiptFormRefusal {
                                    case_index,
                                    actual_cause_kind: error.cause_kind(),
                                },
                            );
                        }
                        if verify_single_use_recovery(
                            FirstFinderStageContractSection::ConsumerUnaccepted,
                            case_index,
                            expected_summary,
                            error,
                        )? {
                            verified_single_use_recovery_count =
                                verified_single_use_recovery_count.saturating_add(1_usize);
                        }
                        verified_runtime_unaccepted_count =
                            verified_runtime_unaccepted_count.saturating_add(1_usize);
                    }
                }
            }
        }

        let mut verified_bound_pair_count = 0_usize;
        for (case_index, case) in payload.boundary_bound_cases.into_iter().enumerate() {
            admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
                declaration: params.declaration,
                plan_parameters: case.at_bound_plan_parameters,
                input_forms: case.at_bound_input_forms,
                collaborators: params.collaborators.clone(),
                finality_wiring: params.finality_wiring,
            })
            .map_err(|refusal| {
                FirstFinderStageContractViolation::AtBoundFormRefused {
                    case_index,
                    refusal: Box::new(refusal),
                }
            })?;

            if admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
                declaration: params.declaration,
                plan_parameters: case.out_of_bound_plan_parameters,
                input_forms: case.out_of_bound_input_forms,
                collaborators: params.collaborators.clone(),
                finality_wiring: params.finality_wiring,
            })
            .is_ok()
            {
                return Err(FirstFinderStageContractViolation::OutOfBoundFormAdmitted {
                    case_index,
                });
            }
            verified_bound_pair_count = verified_bound_pair_count.saturating_add(1_usize);
        }

        let mut verified_malformed_count = 0_usize;
        for (case_index, case) in payload.malformed_value_cases.into_iter().enumerate() {
            let port_params =
                FirstFinderStagePortParams::try_new(FirstFinderStagePortParamsConstructorParams {
                    plan_parameters: case.plan_parameters,
                    target_phase: case.target_phase,
                    lifecycle_action: case.lifecycle_action,
                })
                .map_err(|error| {
                    FirstFinderStageContractViolation::InvalidPortParams {
                        section: FirstFinderStageContractSection::ConsumerMalformed,
                        case_index,
                        error: Box::new(error),
                    }
                })?;

            admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
                declaration: params.declaration,
                plan_parameters: case.plan_parameters,
                input_forms: case.input_forms,
                collaborators: params.collaborators.clone(),
                finality_wiring: params.finality_wiring,
            })
            .map_err(|refusal| {
                FirstFinderStageContractViolation::AcceptedCaseRefused {
                    section: FirstFinderStageContractSection::ConsumerMalformed,
                    case_index,
                    refusal: Box::new(refusal),
                }
            })?;

            let expected_summary = project_expected_unconsumed_summary(&case.payload);
            match call_first_finder_stage(
                deps.call_deps,
                FirstFinderStageCallParams {
                    identifier: params.identifier,
                    port_params,
                },
                case.payload,
            )
            .await
            {
                Ok(output) => {
                    return Err(FirstFinderStageContractViolation::MalformedInputSucceeded {
                        case_index,
                        output_kind: output.kind(),
                    });
                }
                Err(error) => {
                    if error.disposition() != FirstFinderStageDisposition::ValueRefusal {
                        return Err(
                            FirstFinderStageContractViolation::MalformedInputWrongDisposition {
                                case_index,
                                actual_disposition: error.disposition(),
                            },
                        );
                    }
                    if verify_single_use_recovery(
                        FirstFinderStageContractSection::ConsumerMalformed,
                        case_index,
                        expected_summary,
                        error,
                    )? {
                        verified_single_use_recovery_count =
                            verified_single_use_recovery_count.saturating_add(1_usize);
                    }
                    verified_malformed_count = verified_malformed_count.saturating_add(1_usize);
                }
            }
        }

        Ok(FirstFinderStageConsumerContractReport {
            identifier: params.identifier,
            verified_accepted_count,
            verified_unaccepted_count,
            verified_runtime_unaccepted_count,
            verified_bound_pair_count,
            verified_malformed_count,
            verified_single_use_recovery_count,
        })
    })
}

const _: FirstFinderStageConsumerContractFn = run_first_finder_stage_consumer_contract;
