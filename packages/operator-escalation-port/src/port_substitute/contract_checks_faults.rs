//! Fault-injection and virtual-clock lease-lapse checks (`LiveLeaseConflictAndLapsedRecovery` and `OuterEdgeDispositionsAndDataOnlyReplayedFailure`) for [`super::run_operator_escalation_port_contract`].

use crate::call::{
    OperatorEscalationCallParams, OperatorEscalationCallPayload, call_operator_escalation,
};
use crate::declaration::{EscalationRecordDisposition, OperatorEscalationReceiptFormDescriptor};
use crate::error::{
    OperatorEscalationCauseKind, OperatorEscalationDisposition, OperatorEscalationRefusalKind,
};
use crate::port::{OperatorEscalationInput, OperatorEscalationInvocationEnvelope};

use super::contract_helpers::{
    assert_error_classification, build_deterministic_alert, build_deterministic_stage_key,
    call_deps_for_subject, decode_and_verify_receipt, plan_params_for_alert_form, prepare_subject,
    scope_kind_for_form,
};
use super::interface::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    IOperatorEscalationPortContractController, IOperatorEscalationPortContractSubjectFactory,
    OperatorEscalationPortContractCheck, OperatorEscalationPortContractRunnerParams,
    OperatorEscalationPortContractViolation, OperatorEscalationSubstituteState,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
};
use super::interface_contract::{InternalCheckCountReturn, InternalCheckUnitReturn};

fn transition_checked(
    check: OperatorEscalationPortContractCheck,
    controller: &dyn IOperatorEscalationPortContractController,
    target_state: OperatorEscalationSubstituteState,
) -> InternalCheckUnitReturn {
    let _ = controller
        .transition_subject_state(
            TransitionEscalationSubstituteStateParams { target_state },
            TransitionEscalationSubstituteStatePayload,
        )
        .map_err(|source| {
            Box::new(OperatorEscalationPortContractViolation::FaultOrClockControl { check, source })
        })?;
    Ok(())
}

fn advance_clock_checked(
    check: OperatorEscalationPortContractCheck,
    controller: &dyn IOperatorEscalationPortContractController,
    delta_millis: u64,
) -> InternalCheckUnitReturn {
    let _ = controller
        .advance_subject_clock(
            AdvanceEscalationSubstituteClockParams { delta_millis },
            AdvanceEscalationSubstituteClockPayload,
        )
        .map_err(|source| {
            Box::new(OperatorEscalationPortContractViolation::FaultOrClockControl { check, source })
        })?;
    Ok(())
}

pub(super) async fn check_live_lease_conflict_and_lapsed_recovery(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> InternalCheckCountReturn {
    let check = OperatorEscalationPortContractCheck::LiveLeaseConflictAndLapsedRecovery;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let Some(controller) = prepared.fault_controller.as_deref() else {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage,
        ));
    };
    let Some(&alert_form) = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .next()
    else {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    };
    let deps = call_deps_for_subject(&prepared);
    let identifier = prepared.declaration.identifier();
    let plan_params = plan_params_for_alert_form(alert_form);
    let expected_receipt_form =
        OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form);
    let key = build_deterministic_stage_key(
        check,
        scope_kind_for_form(alert_form),
        params.deterministic_seed,
        4_001_u64,
        prepared.current_unix_millis,
    )?;
    let alert = build_deterministic_alert(check, alert_form, key, 1_u32)?;

    transition_checked(
        check,
        controller,
        OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord,
    )?;
    let interrupted_res = call_operator_escalation(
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
    .await;
    match interrupted_res {
        Ok(_) => {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                    check,
                    expected_disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                    expected_refusal: None,
                },
            ));
        }
        Err(err) => {
            assert_error_classification(
                check,
                &err,
                OperatorEscalationDisposition::AmbiguousInFlightFailure,
                None,
            )?;
            if err.cause_kind() != OperatorEscalationCauseKind::MemberSource
                || err.member_source().is_none()
            {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch {
                        check,
                    },
                ));
            }
        }
    }

    transition_checked(
        check,
        controller,
        OperatorEscalationSubstituteState::Healthy,
    )?;
    let live_conflict = call_operator_escalation(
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
    .await;
    match live_conflict {
        Ok(_) => {
            return Err(Box::new(
                OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                    check,
                    expected_disposition: OperatorEscalationDisposition::PreEffectFailure,
                    expected_refusal: Some(OperatorEscalationRefusalKind::LiveLease),
                },
            ));
        }
        Err(err) => {
            assert_error_classification(
                check,
                &err,
                OperatorEscalationDisposition::PreEffectFailure,
                Some(OperatorEscalationRefusalKind::LiveLease),
            )?;
        }
    }

    advance_clock_checked(
        check,
        controller,
        prepared.timing_policy.lease_duration_millis(),
    )?;
    let recovered = call_operator_escalation(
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
    let recovered_view = decode_and_verify_receipt(
        check,
        &recovered.acknowledgement_receipt,
        expected_receipt_form,
        EscalationRecordDisposition::NewlyRecorded,
    )?;
    if recovered_view.fencing_token.sequence() < 2_u64 {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    }

    Ok(3_u32)
}

pub(super) async fn check_outer_edge_dispositions_and_replayed_failure(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    params: OperatorEscalationPortContractRunnerParams,
) -> InternalCheckCountReturn {
    let check =
        OperatorEscalationPortContractCheck::OuterEdgeDispositionsAndDataOnlyReplayedFailure;
    let prepared =
        prepare_subject(subject_factory, check, None, params.initial_unix_millis).await?;
    let Some(controller) = prepared.fault_controller.as_deref() else {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage,
        ));
    };
    let Some(&alert_form) = prepared
        .declaration
        .accepted_incident_alert_forms()
        .iter()
        .next()
    else {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    };
    let deps = call_deps_for_subject(&prepared);
    let identifier = prepared.declaration.identifier();
    let plan_params = plan_params_for_alert_form(alert_form);
    let expected_receipt_form =
        OperatorEscalationReceiptFormDescriptor::from_alert_form(alert_form);
    let scope_kind = scope_kind_for_form(alert_form);

    let fault_cases = [
        (
            OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect,
            OperatorEscalationDisposition::PreEffectFailure,
            5_001_u64,
            false,
            false,
        ),
        (
            OperatorEscalationSubstituteState::SinkPolicyValueRejected,
            OperatorEscalationDisposition::ValueRefusal,
            5_002_u64,
            false,
            false,
        ),
        (
            OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            5_003_u64,
            true,
            false,
        ),
        (
            OperatorEscalationSubstituteState::PostSettlementNotificationFailed,
            OperatorEscalationDisposition::SettledPostEffectFailure,
            5_004_u64,
            true,
            false,
        ),
        (
            OperatorEscalationSubstituteState::ObservedServiceRejectionSettled,
            OperatorEscalationDisposition::SettledPostEffectFailure,
            5_005_u64,
            false,
            true,
        ),
    ];

    let mut verified_cases: u32 = 0;
    for (
        target_state,
        expected_disposition,
        ordinal,
        expect_recorded_replay,
        expect_replayed_failure,
    ) in fault_cases
    {
        let key = build_deterministic_stage_key(
            check,
            scope_kind,
            params.deterministic_seed,
            ordinal,
            prepared.current_unix_millis,
        )?;
        let alert = build_deterministic_alert(check, alert_form, key, 1_u32)?;
        transition_checked(check, controller, target_state)?;
        let res = call_operator_escalation(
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
        .await;
        match res {
            Ok(_) => {
                return Err(Box::new(
                    OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                        check,
                        expected_disposition,
                        expected_refusal: None,
                    },
                ));
            }
            Err(err) => {
                assert_error_classification(check, &err, expected_disposition, None)?;
                if err.cause_kind() != OperatorEscalationCauseKind::MemberSource
                    || err.member_source().is_none()
                {
                    return Err(Box::new(
                        OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch {
                            check,
                        },
                    ));
                }
            }
        }
        verified_cases = verified_cases.saturating_add(1_u32);

        if expect_recorded_replay || expect_replayed_failure {
            transition_checked(
                check,
                controller,
                OperatorEscalationSubstituteState::Healthy,
            )?;
            let replay_res = call_operator_escalation(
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
            .await;
            if expect_recorded_replay {
                let output = replay_res.map_err(|source| {
                    Box::new(
                        OperatorEscalationPortContractViolation::UnexpectedEscalationError {
                            check,
                            source: Box::new(source),
                        },
                    )
                })?;
                let _ = decode_and_verify_receipt(
                    check,
                    &output.acknowledgement_receipt,
                    expected_receipt_form,
                    EscalationRecordDisposition::DeduplicatedReplay,
                )?;
            } else {
                match replay_res {
                    Ok(_) => {
                        return Err(Box::new(
                            OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
                                check,
                                expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                                expected_refusal: Some(
                                    OperatorEscalationRefusalKind::ReplayedSettlement,
                                ),
                            },
                        ));
                    }
                    Err(err) => {
                        assert_error_classification(
                            check,
                            &err,
                            OperatorEscalationDisposition::ValueRefusal,
                            Some(OperatorEscalationRefusalKind::ReplayedSettlement),
                        )?;
                    }
                }
            }
            verified_cases = verified_cases.saturating_add(1_u32);
        }
    }

    Ok(verified_cases)
}
