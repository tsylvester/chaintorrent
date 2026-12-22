//! `test-support` implementations of [`run_claim_stage_producer_contract`] and [`run_claim_stage_consumer_contract`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::acceptance::ClaimStageInputForms;
use crate::declaration::{
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
};
use crate::error::{ClaimStageDisposition, ClaimStageUnconsumedInputForm};
use crate::port::{ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStageOutput};

use super::dispatch::call_claim_stage;
use super::interface::{ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload};
use super::interface_contract::{
    ClaimStageConsumerContractFuture, ClaimStageConsumerContractParams,
    ClaimStageConsumerContractReport, ClaimStageConsumerRefusalCase, ClaimStageContractSection,
    ClaimStageContractViolation, ClaimStageProducerContractFuture,
    ClaimStageProducerContractParams, ClaimStageProducerContractReport, MAX_CONTRACT_CASES,
};

fn validate_case_bounds(
    section: ClaimStageContractSection,
    actual_count: usize,
) -> Result<(), Box<ClaimStageContractViolation>> {
    if actual_count == 0 {
        return Err(Box::new(ClaimStageContractViolation::EmptyCaseList {
            section,
        }));
    }
    if actual_count > MAX_CONTRACT_CASES {
        return Err(Box::new(
            ClaimStageContractViolation::CaseCountExceedsBound {
                section,
                actual_count,
                max_count: MAX_CONTRACT_CASES,
            },
        ));
    }
    Ok(())
}

fn project_expected_unconsumed_form(
    payload: &ClaimStageCallPayload,
) -> ClaimStageUnconsumedInputForm {
    match payload.envelope() {
        ClaimStageInvocationEnvelope::ResumeByKey => ClaimStageUnconsumedInputForm::None,
        ClaimStageInvocationEnvelope::Fresh(input) => match input.as_ref() {
            ClaimStageInput::ClaimEscrow(claim) => ClaimStageUnconsumedInputForm::ClaimEscrow {
                voucher_form: claim.voucher().form_descriptor(),
                intent_form: claim.intent().form_descriptor(),
                handover_secret_form: claim
                    .handover()
                    .map(|handover| handover.issuance_secret.form_descriptor()),
            },
            ClaimStageInput::AddSidecar(sidecar) => {
                ClaimStageUnconsumedInputForm::SignedIntentOnly {
                    intent_form: sidecar.intent().form_descriptor(),
                }
            }
            ClaimStageInput::PublishSuccessor(successor) => {
                ClaimStageUnconsumedInputForm::PublishSuccessor {
                    intent_form: successor.intent().form_descriptor(),
                    deployment_id_form: successor.deployment_id().form_descriptor(),
                    piece_group_key_forms: successor.piece_group_keys().form_descriptors(),
                }
            }
            ClaimStageInput::ReplaceCredential(replace) => {
                ClaimStageUnconsumedInputForm::ReplaceCredential {
                    intent_form: replace.intent().form_descriptor(),
                    credential_form: replace.credential().form_descriptor(),
                    witness_form: replace.witness().form_descriptor(),
                    wrap_coins_form: replace.wrap_coins().form_descriptor(),
                }
            }
            ClaimStageInput::RetireParameterSet(retire) => {
                ClaimStageUnconsumedInputForm::SignedIntentOnly {
                    intent_form: retire.intent().form_descriptor(),
                }
            }
        },
    }
}

fn verify_resume_output_declared(
    case_label: String,
    expected_operation: ClaimStageOperation,
    declared_outputs: &BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>,
    output: &ClaimStageOutput,
) -> Result<(), Box<ClaimStageContractViolation>> {
    let actual_operation = output.operation();
    if actual_operation != expected_operation {
        return Err(Box::new(
            ClaimStageContractViolation::OutputOperationMismatch {
                case_label,
                expected_operation,
                actual_operation,
            },
        ));
    }
    let actual_slots = output.output_slot_forms();
    let all_declared = !actual_slots.is_empty()
        && actual_slots.iter().all(|(slot, form)| {
            declared_outputs
                .get(slot)
                .is_some_and(|allowed| allowed.contains(form))
        });
    if !all_declared {
        return Err(Box::new(
            ClaimStageContractViolation::UndeclaredResumeOutput {
                case_label,
                operation: actual_operation,
                actual_slots,
            },
        ));
    }
    Ok(())
}

enum AcceptedCaseOutcome {
    FreshOutput(ClaimStageOperation),
    ResumeOutput(ClaimStageOperation),
    ResumeSettledOrInFlightRefusal(ClaimStageOperation),
}

async fn execute_producer_or_accepted_case(
    deps: &ClaimStageCallDeps,
    case_label: String,
    call_params: ClaimStageCallParams,
    payload: ClaimStageCallPayload,
    allow_resume_refusal: bool,
) -> Result<AcceptedCaseOutcome, Box<ClaimStageContractViolation>> {
    match payload.envelope() {
        ClaimStageInvocationEnvelope::Fresh(input) => {
            let input_forms = ClaimStageInputForms {
                slots: input.input_slot_forms(),
            };
            let expected_output_forms = (deps.admit_composition)(
                &call_params.member_declaration,
                &call_params.acceptance_plan_params,
                &input_forms,
            )
            .map_err(|refusal| {
                Box::new(ClaimStageContractViolation::FreshAcceptancePrecheckFailed {
                    case_label: case_label.clone(),
                    refusal,
                })
            })?;

            let output = call_claim_stage(deps, call_params, payload)
                .await
                .map_err(|err| {
                    Box::new(ClaimStageContractViolation::UnexpectedError {
                        case_label: case_label.clone(),
                        disposition: err.disposition(),
                        failed_capability: err.failed_capability(),
                        refusal_detail: err.refusal_detail().cloned(),
                    })
                })?;

            let actual_operation = output.operation();
            if actual_operation != expected_output_forms.operation {
                return Err(Box::new(
                    ClaimStageContractViolation::OutputOperationMismatch {
                        case_label,
                        expected_operation: expected_output_forms.operation,
                        actual_operation,
                    },
                ));
            }
            let actual_slots = output.output_slot_forms();
            if actual_slots != expected_output_forms.output_slots {
                return Err(Box::new(
                    ClaimStageContractViolation::OutputSlotFormsMismatch {
                        case_label,
                        expected_slots: expected_output_forms.output_slots,
                        actual_slots,
                    },
                ));
            }
            Ok(AcceptedCaseOutcome::FreshOutput(actual_operation))
        }
        ClaimStageInvocationEnvelope::ResumeByKey => {
            let expected_operation = call_params
                .acceptance_plan_params
                .plan_parameters
                .operation();
            let declared_outputs = call_params
                .member_declaration
                .emitted_output_forms()
                .clone();

            match call_claim_stage(deps, call_params, payload).await {
                Ok(output) => {
                    verify_resume_output_declared(
                        case_label,
                        expected_operation,
                        &declared_outputs,
                        &output,
                    )?;
                    Ok(AcceptedCaseOutcome::ResumeOutput(output.operation()))
                }
                Err(err) => {
                    let disposition = err.disposition();
                    let failed_capability = err.failed_capability();
                    let refusal_detail = err.refusal_detail().cloned();
                    if !allow_resume_refusal {
                        return Err(Box::new(ClaimStageContractViolation::UnexpectedError {
                            case_label,
                            disposition,
                            failed_capability,
                            refusal_detail,
                        }));
                    }
                    let unconsumed_form = err.unconsumed_input_form();
                    let recovered = err.into_unconsumed_inputs();
                    if !unconsumed_form.is_empty() || !recovered.is_empty() {
                        let actual_form = if !unconsumed_form.is_empty() {
                            unconsumed_form
                        } else {
                            recovered.form_summary()
                        };
                        return Err(Box::new(
                            ClaimStageContractViolation::ResumeReturnedUnconsumedInputs {
                                case_label,
                                disposition,
                                actual_form,
                            },
                        ));
                    }
                    match disposition {
                        ClaimStageDisposition::SettledPostEffectFailure
                        | ClaimStageDisposition::AmbiguousInFlightFailure => Ok(
                            AcceptedCaseOutcome::ResumeSettledOrInFlightRefusal(expected_operation),
                        ),
                        ClaimStageDisposition::ValueRefusal
                        | ClaimStageDisposition::PreEffectFailure => {
                            Err(Box::new(ClaimStageContractViolation::UnexpectedError {
                                case_label,
                                disposition,
                                failed_capability,
                                refusal_detail,
                            }))
                        }
                    }
                }
            }
        }
    }
}

async fn execute_consumer_refusal_case(
    deps: &ClaimStageCallDeps,
    case: ClaimStageConsumerRefusalCase,
) -> Result<(ClaimStageOperation, usize), Box<ClaimStageContractViolation>> {
    let ClaimStageConsumerRefusalCase {
        label,
        call_params,
        payload,
        expected_refusal_detail,
    } = case;
    let case_operation = call_params
        .acceptance_plan_params
        .plan_parameters
        .operation();
    let expected_unconsumed_form = project_expected_unconsumed_form(&payload);

    match call_claim_stage(deps, call_params, payload).await {
        Ok(output) => Err(Box::new(ClaimStageContractViolation::UnexpectedSuccess {
            case_label: label,
            operation: output.operation(),
        })),
        Err(err) => {
            let actual_disposition = err.disposition();
            if actual_disposition != ClaimStageDisposition::ValueRefusal {
                return Err(Box::new(
                    ClaimStageContractViolation::WrongRefusalDisposition {
                        case_label: label,
                        expected_disposition: ClaimStageDisposition::ValueRefusal,
                        actual_disposition,
                    },
                ));
            }
            if let Some(expected_detail) = expected_refusal_detail
                && err.refusal_detail() != Some(&expected_detail)
            {
                return Err(Box::new(ClaimStageContractViolation::WrongRefusalDetail {
                    case_label: label,
                    expected_detail,
                    actual_detail: err.refusal_detail().cloned(),
                }));
            }
            let before_form = err.unconsumed_input_form();
            if before_form != expected_unconsumed_form {
                return Err(Box::new(
                    ClaimStageContractViolation::UnconsumedInputsMismatch {
                        case_label: label,
                        expected_form: expected_unconsumed_form,
                        actual_form: before_form,
                    },
                ));
            }
            let recovered = err.into_unconsumed_inputs();
            let after_form = recovered.form_summary();
            if after_form != expected_unconsumed_form {
                return Err(Box::new(
                    ClaimStageContractViolation::UnconsumedInputsMismatch {
                        case_label: label,
                        expected_form: expected_unconsumed_form,
                        actual_form: after_form,
                    },
                ));
            }
            Ok((case_operation, recovered.recovered_count()))
        }
    }
}

/// Reusable `test-support` producer contract runner executing bounded `Fresh` and `ResumeByKey` cases through [`call_claim_stage`] and proving emitted output forms and resume refusal custody (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
pub fn run_claim_stage_producer_contract<'a>(
    deps: &'a ClaimStageCallDeps,
    params: ClaimStageProducerContractParams,
) -> ClaimStageProducerContractFuture<'a> {
    Box::pin(async move {
        if let Err(err) =
            validate_case_bounds(ClaimStageContractSection::Producer, params.cases.len())
        {
            return Err(*err);
        }

        let mut executed_case_count = 0_usize;
        let mut fresh_output_count = 0_usize;
        let mut resume_output_count = 0_usize;
        let mut resume_settled_or_in_flight_refusal_count = 0_usize;
        let mut verified_operations = BTreeSet::new();

        for case in params.cases {
            let outcome = match execute_producer_or_accepted_case(
                deps,
                case.label,
                case.call_params,
                case.payload,
                true,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(err) => return Err(*err),
            };
            executed_case_count = executed_case_count.saturating_add(1);
            match outcome {
                AcceptedCaseOutcome::FreshOutput(op) => {
                    fresh_output_count = fresh_output_count.saturating_add(1);
                    verified_operations.insert(op);
                }
                AcceptedCaseOutcome::ResumeOutput(op) => {
                    resume_output_count = resume_output_count.saturating_add(1);
                    verified_operations.insert(op);
                }
                AcceptedCaseOutcome::ResumeSettledOrInFlightRefusal(op) => {
                    resume_settled_or_in_flight_refusal_count =
                        resume_settled_or_in_flight_refusal_count.saturating_add(1);
                    verified_operations.insert(op);
                }
            }
        }

        Ok(ClaimStageProducerContractReport {
            executed_case_count,
            fresh_output_count,
            resume_output_count,
            resume_settled_or_in_flight_refusal_count,
            verified_operations,
        })
    })
}

/// Reusable `test-support` consumer contract runner executing bounded accepted, unaccepted-form/outside-bound refusal, and malformed-value refusal cases through [`call_claim_stage`] and proving `ValueRefusal` and intact by-move single-use input recovery (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
pub fn run_claim_stage_consumer_contract<'a>(
    deps: &'a ClaimStageCallDeps,
    params: ClaimStageConsumerContractParams,
) -> ClaimStageConsumerContractFuture<'a> {
    Box::pin(async move {
        if let Err(err) = validate_case_bounds(
            ClaimStageContractSection::AcceptedConsumer,
            params.accepted_cases.len(),
        ) {
            return Err(*err);
        }
        if let Err(err) = validate_case_bounds(
            ClaimStageContractSection::FormAndBoundRefusal,
            params.unaccepted_form_and_bound_refusal_cases.len(),
        ) {
            return Err(*err);
        }
        if let Err(err) = validate_case_bounds(
            ClaimStageContractSection::MalformedValueRefusal,
            params.malformed_value_refusal_cases.len(),
        ) {
            return Err(*err);
        }

        let mut accepted_case_count = 0_usize;
        let mut unaccepted_form_and_bound_refusal_count = 0_usize;
        let mut malformed_value_refusal_count = 0_usize;
        let mut recovered_single_use_wrapper_count = 0_usize;
        let mut verified_operations = BTreeSet::new();

        for case in params.accepted_cases {
            let outcome = match execute_producer_or_accepted_case(
                deps,
                case.label,
                case.call_params,
                case.payload,
                false,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(err) => return Err(*err),
            };
            accepted_case_count = accepted_case_count.saturating_add(1);
            match outcome {
                AcceptedCaseOutcome::FreshOutput(op)
                | AcceptedCaseOutcome::ResumeOutput(op)
                | AcceptedCaseOutcome::ResumeSettledOrInFlightRefusal(op) => {
                    verified_operations.insert(op);
                }
            }
        }

        for case in params.unaccepted_form_and_bound_refusal_cases {
            let (op, recovered_count) = match execute_consumer_refusal_case(deps, case).await {
                Ok(result) => result,
                Err(err) => return Err(*err),
            };
            unaccepted_form_and_bound_refusal_count =
                unaccepted_form_and_bound_refusal_count.saturating_add(1);
            recovered_single_use_wrapper_count =
                recovered_single_use_wrapper_count.saturating_add(recovered_count);
            verified_operations.insert(op);
        }

        for case in params.malformed_value_refusal_cases {
            let (op, recovered_count) = match execute_consumer_refusal_case(deps, case).await {
                Ok(result) => result,
                Err(err) => return Err(*err),
            };
            malformed_value_refusal_count = malformed_value_refusal_count.saturating_add(1);
            recovered_single_use_wrapper_count =
                recovered_single_use_wrapper_count.saturating_add(recovered_count);
            verified_operations.insert(op);
        }

        Ok(ClaimStageConsumerContractReport {
            accepted_case_count,
            unaccepted_form_and_bound_refusal_count,
            malformed_value_refusal_count,
            recovered_single_use_wrapper_count,
            verified_operations,
        })
    })
}
