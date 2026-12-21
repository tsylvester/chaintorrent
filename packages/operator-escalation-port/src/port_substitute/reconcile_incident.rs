//! Synchronous single-mutex `IOperatorEscalationPort::reconcile_incident` implementation for [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenComparison, ObservedSettlementFactKind,
};

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationDeclarationError,
    OperatorEscalationFinalityMode, OperatorEscalationInputSlot, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};
use crate::port::{ReconcileIncidentOutput, ReconcileIncidentParams, ReconcileIncidentPayload};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    OperatorEscalationPortSubstitute, OperatorEscalationSubstituteMemberError,
    OperatorEscalationSubstituteState, RecordedEscalatedIncident,
};
use super::interface_substitute::{
    InternalReconcileReturn, StoredEscalationEntry, StoredInFlightEscalation,
    StoredObservedFailure, SubstituteEscalationState,
};
use super::port_helpers::{
    MemberErrorContext, build_observed_rejection_outcome, build_substitute_error,
    compute_lease_deadline,
};
use super::telemetry::{
    emit_lease_duration_event, emit_oversized_alert_event, emit_reconcile_error_event,
    emit_reconcile_success_event,
};

fn execute_reconcile_locked(
    sub: &OperatorEscalationPortSubstitute,
    state: &mut SubstituteEscalationState,
    params: ReconcileIncidentParams,
    payload: ReconcileIncidentPayload,
) -> InternalReconcileReturn {
    let expected_alert_form = params.plan_params.expected_alert_form();
    match state.active_state {
        OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect => {
            return Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::PreEffectFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: None,
                },
            ));
        }
        OperatorEscalationSubstituteState::SinkPolicyValueRejected => {
            return Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::ValueRefusal,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::SinkIntakePolicyRejected,
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: None,
                },
            ));
        }
        OperatorEscalationSubstituteState::Healthy
        | OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord
        | OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit
        | OperatorEscalationSubstituteState::PostSettlementNotificationFailed
        | OperatorEscalationSubstituteState::ObservedServiceRejectionSettled => {}
    }

    let incident_alert_form = payload.retry_alert.as_ref().map_or(
        expected_alert_form,
        OperatorEscalationAlertProduct::form_descriptor,
    );
    let accepted = accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: sub.declaration.clone(),
            plan_params: params.plan_params,
            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
            finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
            repetition_policy: EscalationStageRepetitionPolicy::CrashRepetitionAdmitted,
        },
        OperatorEscalationAcceptancePayload {
            incident_alert_form,
            upstream_descriptors: None,
        },
    )
    .map_err(|_| {
        build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: incident_alert_form,
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: None,
            },
        )
    })?;

    let decoded_retry = match payload.retry_alert {
        None => None,
        Some(alert_product) => {
            let alert_view = alert_product
                .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                    accepted_form: accepted.accepted_alert_form,
                })
                .map_err(|decode_err| {
                    if let OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                        actual_bytes,
                        max_bytes,
                    } = decode_err
                    {
                        emit_oversized_alert_event(actual_bytes, max_bytes);
                    }
                    build_substitute_error(
                        sub,
                        OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::ValueRefusal,
                            source: Box::new(decode_err),
                            member_identifier: Some(sub.declaration.identifier()),
                        },
                        MemberErrorContext {
                            idempotency_key: payload.idempotency_key,
                            escalated_capability: None,
                        },
                    )
                })?;
            let incident_kind = accepted.emitted_receipt_form.incident_kind();
            if !incident_kind.admits_idempotency_scope(payload.idempotency_key.scope_kind()) {
                return Err(build_substitute_error(
                    sub,
                    OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::ValueRefusal,
                        source: Box::new(
                            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                                incident_kind,
                                scope_kind: payload.idempotency_key.scope_kind(),
                            },
                        ),
                        member_identifier: Some(sub.declaration.identifier()),
                    },
                    MemberErrorContext {
                        idempotency_key: payload.idempotency_key,
                        escalated_capability: Some(alert_view.diagnostic().failed_capability),
                    },
                ));
            }
            Some((alert_product, alert_view))
        }
    };

    if let Some(existing) = state.entries.get_mut(&payload.idempotency_key) {
        let (existing_token, existing_form, existing_fp) = match existing {
            StoredEscalationEntry::InFlight(in_flight) => (
                in_flight.active_fencing_token,
                in_flight.alert_form,
                in_flight.alert_fingerprint,
            ),
            StoredEscalationEntry::Recorded(recorded) => (
                recorded.settled_fencing_token,
                recorded.alert_form,
                recorded.alert_fingerprint,
            ),
            StoredEscalationEntry::ObservedFailure(observed) => (
                observed.settled_fencing_token,
                observed.alert_form,
                observed.alert_fingerprint,
            ),
        };
        if payload.fencing_token.compare_to_grant(existing_token)
            == FencingTokenComparison::Superseded
        {
            return Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::PreEffectFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::SupersededReconcileFencingToken {
                            presented_token: payload.fencing_token,
                            active_token: existing_token,
                        },
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: None,
                },
            ));
        }
        if existing_form != expected_alert_form {
            return Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::ReceiptFormRefusal {
                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                    received_form: expected_alert_form,
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: None,
                },
            ));
        }
        if existing_fp != payload.expected_alert_fingerprint {
            return Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::KeyPayloadMismatch {
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: None,
                },
            ));
        }

        match existing {
            StoredEscalationEntry::Recorded(recorded) => {
                recorded.replay_count = recorded.replay_count.saturating_add(1_u32);
                let replay_view = OperatorEscalationReceiptView {
                    idempotency_key: payload.idempotency_key,
                    fencing_token: recorded.settled_fencing_token,
                    alert_fingerprint: payload.expected_alert_fingerprint,
                    failed_capability: recorded.initial_receipt_view.failed_capability,
                    degraded_dependency: recorded.initial_receipt_view.degraded_dependency,
                    compatibility_status: recorded.initial_receipt_view.compatibility_status,
                    durable_job_state: recorded.initial_receipt_view.durable_job_state,
                    recovery_action: recorded.initial_receipt_view.recovery_action,
                    record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                    recorded_at_unix_millis: recorded
                        .recorded_at_unix_millis
                        .max(payload.idempotency_key.issued_at_unix_millis()),
                };
                let receipt = OperatorEscalationReceiptProduct::try_new(
                    OperatorEscalationReceiptProductConstructorParams {
                        form_descriptor: recorded.receipt_form,
                        view: replay_view,
                    },
                )
                .map_err(|err| {
                    build_substitute_error(
                        sub,
                        OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::ValueRefusal,
                            source: Box::new(err),
                            member_identifier: Some(sub.declaration.identifier()),
                        },
                        MemberErrorContext {
                            idempotency_key: payload.idempotency_key,
                            escalated_capability: Some(replay_view.failed_capability),
                        },
                    )
                })?;
                return Ok(ReconcileIncidentOutput {
                    recorded_receipt: Some(receipt),
                });
            }
            StoredEscalationEntry::ObservedFailure(observed) => {
                return Err(build_substitute_error(
                    sub,
                    OperatorEscalationTypedFailure::ReplayedFailure {
                        disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                        outcome: observed.outcome.clone(),
                        member_identifier: Some(sub.declaration.identifier()),
                    },
                    MemberErrorContext {
                        idempotency_key: payload.idempotency_key,
                        escalated_capability: None,
                    },
                ));
            }
            StoredEscalationEntry::InFlight(_) => {}
        }
    }

    let Some((alert_product, alert_view)) = decoded_retry else {
        return Ok(ReconcileIncidentOutput {
            recorded_receipt: None,
        });
    };

    let diag = alert_view.diagnostic();
    let cap = Some(diag.failed_capability);
    let current_ts = state.current_unix_millis;
    let updated_last_token = match state.last_issued_fencing_token {
        None => payload.fencing_token,
        Some(prev) => prev.max(payload.fencing_token),
    };

    if state.active_state == OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord {
        let lease_expires_at = compute_lease_deadline(
            sub,
            current_ts,
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: cap,
            },
        )?;
        state.last_issued_fencing_token = Some(updated_last_token);
        let _ = state.entries.insert(
            payload.idempotency_key,
            StoredEscalationEntry::InFlight(Box::new(StoredInFlightEscalation {
                active_fencing_token: payload.fencing_token,
                lease_expires_at_unix_millis: lease_expires_at,
                alert_fingerprint: payload.expected_alert_fingerprint,
                alert_form: accepted.accepted_alert_form,
                alert_product,
                alert_view,
            })),
        );
        emit_lease_duration_event(sub.timing_policy.lease_duration_millis(), current_ts);
        return Err(build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                source: Box::new(
                    OperatorEscalationSubstituteMemberError::InFlightDeliveryInterrupted,
                ),
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: cap,
            },
        ));
    }

    if state.active_state == OperatorEscalationSubstituteState::ObservedServiceRejectionSettled {
        let settled_at = current_ts.max(payload.idempotency_key.issued_at_unix_millis());
        let outcome = build_observed_rejection_outcome(
            sub,
            payload.fencing_token,
            settled_at,
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: cap,
            },
        )?;
        state.last_issued_fencing_token = Some(updated_last_token);
        let _ = state.entries.insert(
            payload.idempotency_key,
            StoredEscalationEntry::ObservedFailure(Box::new(StoredObservedFailure {
                settled_fencing_token: payload.fencing_token,
                alert_fingerprint: payload.expected_alert_fingerprint,
                alert_form: accepted.accepted_alert_form,
                outcome,
            })),
        );
        return Err(build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::SettledPostEffectFailure,
                source: Box::new(
                    OperatorEscalationSubstituteMemberError::ObservedCounterpartyRejectionSettled {
                        fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                    },
                ),
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: cap,
            },
        ));
    }

    let recorded_at_unix_millis = current_ts
        .max(payload.idempotency_key.issued_at_unix_millis())
        .max(diag.escalated_at_unix_millis);
    let initial_receipt_view = OperatorEscalationReceiptView {
        idempotency_key: payload.idempotency_key,
        fencing_token: payload.fencing_token,
        alert_fingerprint: payload.expected_alert_fingerprint,
        failed_capability: diag.failed_capability,
        degraded_dependency: diag.degraded_dependency,
        compatibility_status: diag.compatibility_status,
        durable_job_state: diag.durable_job_state,
        recovery_action: diag.recovery_action,
        record_disposition: EscalationRecordDisposition::NewlyRecorded,
        recorded_at_unix_millis,
    };
    let initial_receipt_product = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: accepted.emitted_receipt_form,
            view: initial_receipt_view,
        },
    )
    .map_err(|err| {
        build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                source: Box::new(err),
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: cap,
            },
        )
    })?;
    state.last_issued_fencing_token = Some(updated_last_token);
    let _ = state.entries.insert(
        payload.idempotency_key,
        StoredEscalationEntry::Recorded(Box::new(RecordedEscalatedIncident {
            idempotency_key: payload.idempotency_key,
            settled_fencing_token: payload.fencing_token,
            alert_fingerprint: payload.expected_alert_fingerprint,
            alert_form: accepted.accepted_alert_form,
            alert_product,
            alert_view,
            receipt_form: accepted.emitted_receipt_form,
            initial_receipt_product: initial_receipt_product.clone(),
            initial_receipt_view,
            recorded_at_unix_millis,
            replay_count: 0_u32,
        })),
    );
    match state.active_state {
        OperatorEscalationSubstituteState::Healthy => Ok(ReconcileIncidentOutput {
            recorded_receipt: Some(initial_receipt_product),
        }),
        OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit => {
            Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::PostCommitAcknowledgementLost,
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: cap,
                },
            ))
        }
        OperatorEscalationSubstituteState::PostSettlementNotificationFailed => {
            Err(build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::SettledPostEffectFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::OperatorSurfaceNotificationFailed,
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: cap,
                },
            ))
        }
        OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
        | OperatorEscalationSubstituteState::SinkPolicyValueRejected
        | OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord
        | OperatorEscalationSubstituteState::ObservedServiceRejectionSettled => {
            Ok(ReconcileIncidentOutput {
                recorded_receipt: Some(initial_receipt_product),
            })
        }
    }
}

pub(super) fn reconcile_incident_sync(
    sub: &OperatorEscalationPortSubstitute,
    params: ReconcileIncidentParams,
    payload: ReconcileIncidentPayload,
) -> InternalReconcileReturn {
    let expected_alert_form = params.plan_params.expected_alert_form();
    let member_id = sub.declaration.identifier();
    let key = payload.idempotency_key;
    let span = tracing::info_span!(
        "operator_escalation_substitute_reconcile",
        run_key_scope = key.scope_kind().name(),
        run_key_issued_at_unix_millis = key.issued_at_unix_millis(),
        stage_id = expected_alert_form.name(),
        member_id = member_id.name(),
    );
    let _entered = span.enter();
    let mut guard = lock_state(&sub.shared_state);
    let duration_millis = guard
        .current_unix_millis
        .saturating_sub(key.issued_at_unix_millis());
    let outcome = execute_reconcile_locked(sub, &mut guard, params, payload);
    drop(guard);
    match &outcome {
        Ok(output) => {
            emit_reconcile_success_event(
                duration_millis,
                expected_alert_form,
                member_id,
                output.recorded_receipt.is_some(),
            );
        }
        Err(err) => {
            emit_reconcile_error_event(duration_millis, expected_alert_form, member_id, err);
        }
    }
    outcome
}
