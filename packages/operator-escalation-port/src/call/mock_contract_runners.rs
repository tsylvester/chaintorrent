//! Reusable `test-support` producer contract test runner (`run_operator_escalation_producer_contract`) and shared contract-runner checks for [`super`].

use std::collections::BTreeSet;

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use crate::declaration::{
    EscalationCrashRepetition, EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationFinalityMode, OperatorEscalationMemberDeclaration,
    OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductReceiptParams,
};
use crate::port::{
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
};

use super::call_operator_escalation;
use super::interface::{
    InternalContractCheckReturn, MAX_CONTRACT_SAMPLES_PER_FORM, MIN_CONTRACT_SAMPLES_PER_FORM,
    OperatorEscalationCallDeps, OperatorEscalationCallParams, OperatorEscalationCallPayload,
    OperatorEscalationContractError, OperatorEscalationContractRunnerParams,
    OperatorEscalationProducerContractFuture, OperatorEscalationProducerContractPayload,
    OperatorEscalationProducerContractSuccessReturn, ProducerContractEnvelopeCoverage,
};
use super::mock_contract_fixtures::generate_distinct_valid_samples;

pub(super) fn repetition_policy_for_declaration(
    declaration: &OperatorEscalationMemberDeclaration,
) -> EscalationStageRepetitionPolicy {
    match declaration.crash_repetition() {
        EscalationCrashRepetition::KeyDeduplicated => {
            EscalationStageRepetitionPolicy::KeyDeduplicatedOnly
        }
        EscalationCrashRepetition::MayRepeatAfterCrash => {
            EscalationStageRepetitionPolicy::CrashRepetitionAdmitted
        }
    }
}

pub(super) fn validate_runner_preconditions(
    deps: &OperatorEscalationCallDeps,
    params: &OperatorEscalationContractRunnerParams,
) -> InternalContractCheckReturn {
    if !(MIN_CONTRACT_SAMPLES_PER_FORM..=MAX_CONTRACT_SAMPLES_PER_FORM)
        .contains(&params.sample_count_per_form)
    {
        return Err(Box::new(
            OperatorEscalationContractError::SampleCountOutOfBounds {
                actual_samples: params.sample_count_per_form,
                min_samples: MIN_CONTRACT_SAMPLES_PER_FORM,
                max_samples: MAX_CONTRACT_SAMPLES_PER_FORM,
            },
        ));
    }
    let identifier = params.declaration.identifier();
    if !deps.members.contains_key(&identifier) {
        return Err(Box::new(
            OperatorEscalationContractError::MissingMemberHandle { identifier },
        ));
    }
    Ok(())
}

pub(super) fn verify_emitted_receipt(
    output: &OperatorEscalationOutput,
    expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    expected_disposition: EscalationRecordDisposition,
) -> InternalContractCheckReturn {
    let actual_receipt_form = output.acknowledgement_receipt.form_descriptor();
    if actual_receipt_form != expected_receipt_form {
        return Err(Box::new(
            OperatorEscalationContractError::MismatchedReceiptForm {
                expected_receipt_form,
                actual_receipt_form,
            },
        ));
    }
    let decoded = output
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_receipt_form,
        })
        .map_err(|source| {
            Box::new(OperatorEscalationContractError::ReceiptDecode {
                expected_receipt_form,
                source,
            })
        })?;
    if decoded.record_disposition != expected_disposition {
        return Err(Box::new(
            OperatorEscalationContractError::UnexpectedResumeDisposition {
                expected_disposition,
                actual_disposition: decoded.record_disposition,
            },
        ));
    }
    Ok(())
}

/// Verifies over deterministic seeded `arb_operator_escalation_alert_product_for_form` samples across every accepted alert form that [`super::call_operator_escalation`] emits receipts matching `accept_operator_escalation` and passing `decode_receipt` across `Fresh` and optional `ResumeByKey` replay.
pub fn run_operator_escalation_producer_contract<'a>(
    deps: &'a OperatorEscalationCallDeps,
    params: OperatorEscalationContractRunnerParams,
    payload: OperatorEscalationProducerContractPayload,
) -> OperatorEscalationProducerContractFuture<'a> {
    Box::pin(async move {
        validate_runner_preconditions(deps, &params).map_err(|err| *err)?;
        let identifier = params.declaration.identifier();
        let repetition_policy = repetition_policy_for_declaration(&params.declaration);
        let accepted_forms: Vec<OperatorEscalationAlertFormDescriptor> = params
            .declaration
            .accepted_incident_alert_forms()
            .iter()
            .copied()
            .collect();
        let mut used_keys = BTreeSet::new();
        let mut verified_alert_forms = BTreeSet::new();
        let mut fresh_invocations_verified: u32 = 0;
        let mut resume_invocations_verified: u32 = 0;

        for alert_form in accepted_forms {
            let plan_params = OperatorEscalationPlanParams {
                expected_incident_kind: alert_form.incident_kind(),
                expected_protocol_profile: alert_form.protocol_profile(),
            };
            let accepted = accept_operator_escalation(
                &OperatorEscalationAcceptanceDeps,
                OperatorEscalationAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params,
                    stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
                    finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
                    repetition_policy,
                },
                OperatorEscalationAcceptancePayload {
                    incident_alert_form: alert_form,
                    upstream_descriptors: None,
                },
            )
            .map_err(OperatorEscalationContractError::Acceptance)?;

            let samples = generate_distinct_valid_samples(
                alert_form,
                params.sample_count_per_form,
                params.deterministic_seed,
                0x11_u8,
                &mut used_keys,
            )
            .map_err(|err| *err)?;

            let call_params = OperatorEscalationCallParams {
                identifier,
                plan_params,
            };
            for sample in samples {
                let fresh_output = call_operator_escalation(
                    deps,
                    call_params,
                    OperatorEscalationCallPayload {
                        idempotency_key: sample.idempotency_key,
                        envelope: OperatorEscalationInvocationEnvelope::Fresh(
                            OperatorEscalationInput {
                                incident_alert: sample.alert_product,
                            },
                        ),
                    },
                )
                .await
                .map_err(|error| {
                    OperatorEscalationContractError::UnexpectedCallFailure { alert_form, error }
                })?;
                verify_emitted_receipt(
                    &fresh_output,
                    accepted.emitted_receipt_form,
                    EscalationRecordDisposition::NewlyRecorded,
                )
                .map_err(|err| *err)?;
                fresh_invocations_verified = fresh_invocations_verified.saturating_add(1_u32);

                match payload.envelope_coverage {
                    ProducerContractEnvelopeCoverage::SingleFreshPass => {}
                    ProducerContractEnvelopeCoverage::WithResumeReplay => {
                        let resume_output = call_operator_escalation(
                            deps,
                            call_params,
                            OperatorEscalationCallPayload {
                                idempotency_key: sample.idempotency_key,
                                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
                            },
                        )
                        .await
                        .map_err(|error| {
                            OperatorEscalationContractError::UnexpectedCallFailure {
                                alert_form,
                                error,
                            }
                        })?;
                        verify_emitted_receipt(
                            &resume_output,
                            accepted.emitted_receipt_form,
                            EscalationRecordDisposition::DeduplicatedReplay,
                        )
                        .map_err(|err| *err)?;
                        resume_invocations_verified =
                            resume_invocations_verified.saturating_add(1_u32);
                    }
                }
            }
            let _ = verified_alert_forms.insert(alert_form);
        }

        Ok(OperatorEscalationProducerContractSuccessReturn {
            identifier,
            verified_alert_forms,
            fresh_invocations_verified,
            resume_invocations_verified,
        })
    })
}
