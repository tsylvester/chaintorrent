//! Baseline producer/consumer conformance, fresh deduplication and `ResumeByKey` replay, and key-payload mismatch / plan-form refusal checks for [`super::run_operator_escalation_port_contract`].

use std::collections::BTreeSet;

use crate::call::{
    OperatorEscalationCallParams, OperatorEscalationCallPayload,
    OperatorEscalationConsumerContractPayload, OperatorEscalationContractRunnerParams,
    OperatorEscalationProducerContractPayload, ProducerContractEnvelopeCoverage,
    call_operator_escalation, run_operator_escalation_consumer_contract,
    run_operator_escalation_producer_contract,
};
use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationMemberDeclaration,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationTypedDeclarationParams,
};
use crate::error::{OperatorEscalationDisposition, OperatorEscalationRefusalKind};
use crate::port::{OperatorEscalationInput, OperatorEscalationInvocationEnvelope};

use super::contract_helpers::{
    alternate_alert_form, assert_error_classification, build_deterministic_alert,
    build_deterministic_stage_key, call_deps_for_subject, decode_and_verify_receipt,
    plan_params_for_alert_form, prepare_subject, scope_kind_for_form,
};
use super::interface::{
    IOperatorEscalationPortContractSubjectFactory, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractRunnerParams,
    OperatorEscalationPortContractViolation,
};
use super::interface_contract::InternalCheckCountReturn;

pub(super) struct BaselineCheckResult {
    pub(super) member_identifier: crate::declaration::OperatorEscalationIdentifier,
    pub(super) verified_cases: u32,
}

pub(super) async fn check_baseline_producer_and_consumer(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> Result<BaselineCheckResult, Box<OperatorEscalationPortContractViolation>> {
    let check = OperatorEscalationPortContractCheck::ProducerAndConsumerBaselineConformance;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    if params.fault_coverage
        == OperatorEscalationPortContractFaultCoverage::FullFaultAndLeaseInjection
        && prepared.fault_controller.is_none()
    {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage,
        ));
    }
    let member_identifier = prepared.declaration.identifier();
    let deps = call_deps_for_subject(&prepared);
    let runner_params = OperatorEscalationContractRunnerParams {
        declaration: prepared.declaration.clone(),
        sample_count_per_form: params.sample_count_per_form,
        deterministic_seed: params.deterministic_seed,
    };
    let producer_report = run_operator_escalation_producer_contract(
        &deps,
        runner_params.clone(),
        OperatorEscalationProducerContractPayload {
            envelope_coverage: ProducerContractEnvelopeCoverage::WithResumeReplay,
        },
    )
    .await
    .map_err(|err| {
        Box::new(OperatorEscalationPortContractViolation::BaselineCallContract(Box::new(err)))
    })?;
    let consumer_prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let consumer_deps = call_deps_for_subject(&consumer_prepared);
    let consumer_report = run_operator_escalation_consumer_contract(
        &consumer_deps,
        runner_params,
        OperatorEscalationConsumerContractPayload,
    )
    .await
    .map_err(|err| {
        Box::new(OperatorEscalationPortContractViolation::BaselineCallContract(Box::new(err)))
    })?;

    let mut total_cases = producer_report
        .fresh_invocations_verified
        .saturating_add(producer_report.resume_invocations_verified)
        .saturating_add(consumer_report.accepted_samples_verified)
        .saturating_add(consumer_report.boundary_cases_verified)
        .saturating_add(consumer_report.malformed_cases_verified);

    if let Some(&first_form) = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .next()
        && prepared.declaration.accepted_incident_alert_forms().len() > 1
    {
        let narrowed_decl =
            OperatorEscalationMemberDeclaration::new(OperatorEscalationTypedDeclarationParams {
                identifier: prepared.declaration.identifier(),
                primary_accepted_alert_form: first_form,
                additional_accepted_alert_forms: BTreeSet::new(),
                declared_inner_dependencies: prepared
                    .declaration
                    .declared_inner_dependencies()
                    .clone(),
                crash_repetition: prepared.declaration.crash_repetition(),
                can_fail_after_plan_admission: prepared.declaration.can_fail_after_plan_admission(),
            });
        let narrowed_prepared = prepare_subject(
            subject_factory,
            check,
            Some(narrowed_decl.clone()),
            params.initial_unix_millis,
        )
        .await?;
        let narrowed_deps = call_deps_for_subject(&narrowed_prepared);
        let narrowed_report = run_operator_escalation_consumer_contract(
            &narrowed_deps,
            OperatorEscalationContractRunnerParams {
                declaration: narrowed_decl,
                sample_count_per_form: 1_u32,
                deterministic_seed: params.deterministic_seed.wrapping_add(1_u64),
            },
            OperatorEscalationConsumerContractPayload,
        )
        .await
        .map_err(|err| {
            Box::new(OperatorEscalationPortContractViolation::BaselineCallContract(Box::new(err)))
        })?;
        total_cases = total_cases
            .saturating_add(narrowed_report.accepted_samples_verified)
            .saturating_add(narrowed_report.boundary_cases_verified)
            .saturating_add(narrowed_report.malformed_cases_verified);
    }

    Ok(BaselineCheckResult {
        member_identifier,
        verified_cases: total_cases,
    })
}

pub(super) async fn check_fresh_deduplication_and_resume_replay(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> InternalCheckCountReturn {
    let check = OperatorEscalationPortContractCheck::FreshDeduplicationAndResumeByKeyReplay;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let deps = call_deps_for_subject(&prepared);
    let identifier = prepared.declaration.identifier();
    let accepted_forms: Vec<_> = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .copied()
        .collect();
    let mut verified_cases: u32 = 0;

    for (idx, alert_form) in accepted_forms.into_iter().enumerate() {
        let ordinal = u64::try_from(idx).unwrap_or(0_u64).saturating_add(100_u64);
        let scope_kind = scope_kind_for_form(alert_form);
        let key = build_deterministic_stage_key(
            check,
            scope_kind,
            params.deterministic_seed,
            ordinal,
            prepared.current_unix_millis,
        )?;
        let alert = build_deterministic_alert(check, alert_form, key, 1_u32)?;
        let plan_params = plan_params_for_alert_form(alert_form);
        let expected_receipt_form =
            OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form);

        let fresh_out = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alert.clone(),
                }),
            },
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::UnexpectedEscalationError {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
        let fresh_view = decode_and_verify_receipt(
            check,
            &fresh_out.acknowledgement_receipt,
            expected_receipt_form,
            EscalationRecordDisposition::NewlyRecorded,
        )?;

        let fresh_replay_out = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alert,
                }),
            },
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::UnexpectedEscalationError {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
        let fresh_replay_view = decode_and_verify_receipt(
            check,
            &fresh_replay_out.acknowledgement_receipt,
            expected_receipt_form,
            EscalationRecordDisposition::DeduplicatedReplay,
        )?;
        if fresh_replay_view.fencing_token != fresh_view.fencing_token
            || fresh_replay_view.alert_fingerprint != fresh_view.alert_fingerprint
        {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            ));
        }

        let resume_out = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::UnexpectedEscalationError {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
        let resume_view = decode_and_verify_receipt(
            check,
            &resume_out.acknowledgement_receipt,
            expected_receipt_form,
            EscalationRecordDisposition::DeduplicatedReplay,
        )?;
        if resume_view.fencing_token != fresh_view.fencing_token
            || resume_view.alert_fingerprint != fresh_view.alert_fingerprint
        {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            ));
        }

        let unknown_key = build_deterministic_stage_key(
            check,
            scope_kind,
            params.deterministic_seed,
            ordinal.saturating_add(1_000_u64),
            prepared.current_unix_millis,
        )?;
        let unknown_res = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: unknown_key,
                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        match unknown_res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                        expected_refusal: None,
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(
                    check,
                    &err,
                    OperatorEscalationDisposition::ValueRefusal,
                    None,
                )?;
            }
        }
        verified_cases = verified_cases.saturating_add(4_u32);
    }

    Ok(verified_cases)
}

pub(super) async fn check_key_payload_mismatch_and_plan_form_refusal(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> InternalCheckCountReturn {
    let check = OperatorEscalationPortContractCheck::KeyPayloadMismatchAndPlanFormRefusal;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let deps = call_deps_for_subject(&prepared);
    let identifier = prepared.declaration.identifier();
    let accepted_forms: Vec<_> = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .copied()
        .collect();
    let mut verified_cases: u32 = 0;

    for (idx, alert_form) in accepted_forms.into_iter().enumerate() {
        let ordinal = u64::try_from(idx)
            .unwrap_or(0_u64)
            .saturating_add(2_000_u64);
        let key = build_deterministic_stage_key(
            check,
            scope_kind_for_form(alert_form),
            params.deterministic_seed,
            ordinal,
            prepared.current_unix_millis,
        )?;
        let alert_v1 = build_deterministic_alert(check, alert_form, key, 1_u32)?;
        let alert_v2 = build_deterministic_alert(check, alert_form, key, 2_u32)?;
        let plan_params = plan_params_for_alert_form(alert_form);

        let _ = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alert_v1,
                }),
            },
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::UnexpectedEscalationError {
                    check,
                    source: Box::new(source),
                },
            )
        })?;

        let mismatch_res = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alert_v2,
                }),
            },
        )
        .await;
        match mismatch_res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                        expected_refusal: Some(OperatorEscalationRefusalKind::KeyPayload),
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(
                    check,
                    &err,
                    OperatorEscalationDisposition::ValueRefusal,
                    Some(OperatorEscalationRefusalKind::KeyPayload),
                )?;
            }
        }

        let alt_form = alternate_alert_form(alert_form);
        let alt_plan = plan_params_for_alert_form(alt_form);
        let resume_plan_res = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params: alt_plan,
            },
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        match resume_plan_res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                        expected_refusal: Some(OperatorEscalationRefusalKind::ReceiptForm),
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(
                    check,
                    &err,
                    OperatorEscalationDisposition::ValueRefusal,
                    Some(OperatorEscalationRefusalKind::ReceiptForm),
                )?;
            }
        }

        let fresh_wrong_form_key = build_deterministic_stage_key(
            check,
            scope_kind_for_form(alt_form),
            params.deterministic_seed,
            ordinal.saturating_add(500_u64),
            prepared.current_unix_millis,
        )?;
        let alt_alert = build_deterministic_alert(check, alt_form, fresh_wrong_form_key, 1_u32)?;
        let fresh_plan_res = call_operator_escalation(
            &deps,
            OperatorEscalationCallParams {
                identifier,
                plan_params,
            },
            OperatorEscalationCallPayload {
                idempotency_key: fresh_wrong_form_key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alt_alert,
                }),
            },
        )
        .await;
        match fresh_plan_res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                        expected_refusal: Some(OperatorEscalationRefusalKind::ReceiptForm),
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(
                    check,
                    &err,
                    OperatorEscalationDisposition::ValueRefusal,
                    Some(OperatorEscalationRefusalKind::ReceiptForm),
                )?;
            }
        }
        verified_cases = verified_cases.saturating_add(3_u32);
    }

    Ok(verified_cases)
}
