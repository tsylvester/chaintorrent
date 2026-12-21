//! Synchronous single-mutex `IOperatorEscalationPort::escalate_incident` implementation for [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, ObservedSettlementFactKind, StageIdempotencyKey,
};

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationAlertView, OperatorEscalationDeclarationError,
    OperatorEscalationFinalityMode, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};
use crate::port::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutput,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    OperatorEscalationPortSubstitute, OperatorEscalationSubstituteMemberError,
    OperatorEscalationSubstituteState, RecordedEscalatedIncident,
};
use super::interface_substitute::{
    InternalEscalateReturn, StoredEscalationEntry, StoredInFlightEscalation, StoredObservedFailure,
    SubstituteEscalationState,
};
use super::port_helpers::{
    MemberErrorContext, build_observed_rejection_outcome, build_substitute_error,
    compute_alert_fingerprint, compute_lease_deadline, next_monotonic_fencing_token,
    serve_recorded_replay,
};
use super::telemetry::{
    emit_escalate_error_event, emit_escalate_success_event, emit_lease_duration_event,
    emit_oversized_alert_event,
};

enum ResolvedFreshOrResume {
    Fresh {
        alert_product: OperatorEscalationAlertProduct,
        alert_view: Box<OperatorEscalationAlertView>,
        alert_fingerprint: InputFingerprint,
    },
    ResumeByKey,
}

struct CommitAlertContext {
    idempotency_key: StageIdempotencyKey,
    alert_form: OperatorEscalationAlertFormDescriptor,
    receipt_form: OperatorEscalationReceiptFormDescriptor,
    alert_product: OperatorEscalationAlertProduct,
    alert_view: OperatorEscalationAlertView,
    alert_fingerprint: InputFingerprint,
}

fn commit_escalated_incident(
    sub: &OperatorEscalationPortSubstitute,
    state: &mut SubstituteEscalationState,
    commit: CommitAlertContext,
) -> InternalEscalateReturn {
    let diag = commit.alert_view.diagnostic();
    let cap = Some(diag.failed_capability);
    let current_ts = state.current_unix_millis;
    if state.active_state == OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord {
        let lease_expires_at = compute_lease_deadline(
            sub,
            current_ts,
            MemberErrorContext {
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        )?;
        let token = next_monotonic_fencing_token(
            sub,
            state.last_issued_fencing_token,
            MemberErrorContext {
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        )?;
        state.last_issued_fencing_token = Some(token);
        let _ = state.entries.insert(
            commit.idempotency_key,
            StoredEscalationEntry::InFlight(Box::new(StoredInFlightEscalation {
                active_fencing_token: token,
                lease_expires_at_unix_millis: lease_expires_at,
                alert_fingerprint: commit.alert_fingerprint,
                alert_form: commit.alert_form,
                alert_product: commit.alert_product,
                alert_view: commit.alert_view,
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
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        ));
    }

    let token = next_monotonic_fencing_token(
        sub,
        state.last_issued_fencing_token,
        MemberErrorContext {
            idempotency_key: commit.idempotency_key,
            escalated_capability: cap,
        },
    )?;

    if state.active_state == OperatorEscalationSubstituteState::ObservedServiceRejectionSettled {
        let settled_at = current_ts.max(commit.idempotency_key.issued_at_unix_millis());
        let outcome = build_observed_rejection_outcome(
            sub,
            token,
            settled_at,
            MemberErrorContext {
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        )?;
        state.last_issued_fencing_token = Some(token);
        let _ = state.entries.insert(
            commit.idempotency_key,
            StoredEscalationEntry::ObservedFailure(Box::new(StoredObservedFailure {
                settled_fencing_token: token,
                alert_fingerprint: commit.alert_fingerprint,
                alert_form: commit.alert_form,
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
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        ));
    }

    let receipt_idempotency_key = if commit
        .receipt_form
        .incident_kind()
        .admits_idempotency_scope(commit.idempotency_key.scope_kind())
    {
        commit.idempotency_key
    } else {
        diag.idempotency_key
    };
    let recorded_at_unix_millis = current_ts
        .max(receipt_idempotency_key.issued_at_unix_millis())
        .max(diag.escalated_at_unix_millis);
    let initial_receipt_view = OperatorEscalationReceiptView {
        idempotency_key: receipt_idempotency_key,
        fencing_token: token,
        alert_fingerprint: commit.alert_fingerprint,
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
            form_descriptor: commit.receipt_form,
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
                idempotency_key: commit.idempotency_key,
                escalated_capability: cap,
            },
        )
    })?;
    state.last_issued_fencing_token = Some(token);
    let _ = state.entries.insert(
        commit.idempotency_key,
        StoredEscalationEntry::Recorded(Box::new(RecordedEscalatedIncident {
            idempotency_key: commit.idempotency_key,
            settled_fencing_token: token,
            alert_fingerprint: commit.alert_fingerprint,
            alert_form: commit.alert_form,
            alert_product: commit.alert_product,
            alert_view: commit.alert_view,
            receipt_form: commit.receipt_form,
            initial_receipt_product: initial_receipt_product.clone(),
            initial_receipt_view,
            recorded_at_unix_millis,
            replay_count: 0_u32,
        })),
    );
    match state.active_state {
        OperatorEscalationSubstituteState::Healthy => Ok(OperatorEscalationOutput {
            acknowledgement_receipt: initial_receipt_product,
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
                    idempotency_key: commit.idempotency_key,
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
                    idempotency_key: commit.idempotency_key,
                    escalated_capability: cap,
                },
            ))
        }
        OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
        | OperatorEscalationSubstituteState::SinkPolicyValueRejected
        | OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord
        | OperatorEscalationSubstituteState::ObservedServiceRejectionSettled => {
            Ok(OperatorEscalationOutput {
                acknowledgement_receipt: initial_receipt_product,
            })
        }
    }
}

fn execute_escalate_locked(
    sub: &OperatorEscalationPortSubstitute,
    state: &mut SubstituteEscalationState,
    params: EscalateIncidentParams,
    payload: EscalateIncidentPayload,
) -> InternalEscalateReturn {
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

    let incident_alert_form = match &payload.envelope {
        OperatorEscalationInvocationEnvelope::Fresh(input) => {
            input.incident_alert.form_descriptor()
        }
        OperatorEscalationInvocationEnvelope::ResumeByKey => expected_alert_form,
    };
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

    let resolved = match payload.envelope {
        OperatorEscalationInvocationEnvelope::Fresh(input) => {
            let alert_view = input
                .incident_alert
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
            let alert_fingerprint = compute_alert_fingerprint(
                sub,
                &input.incident_alert,
                MemberErrorContext {
                    idempotency_key: payload.idempotency_key,
                    escalated_capability: Some(alert_view.diagnostic().failed_capability),
                },
            )?;
            ResolvedFreshOrResume::Fresh {
                alert_product: input.incident_alert,
                alert_view: Box::new(alert_view),
                alert_fingerprint,
            }
        }
        OperatorEscalationInvocationEnvelope::ResumeByKey => ResolvedFreshOrResume::ResumeByKey,
    };

    if let Some(existing) = state.entries.get_mut(&payload.idempotency_key) {
        let (existing_fp, existing_form) = match existing {
            StoredEscalationEntry::InFlight(in_flight) => {
                (in_flight.alert_fingerprint, in_flight.alert_form)
            }
            StoredEscalationEntry::Recorded(recorded) => {
                (recorded.alert_fingerprint, recorded.alert_form)
            }
            StoredEscalationEntry::ObservedFailure(observed) => {
                (observed.alert_fingerprint, observed.alert_form)
            }
        };
        match &resolved {
            ResolvedFreshOrResume::Fresh {
                alert_fingerprint, ..
            } => {
                if *alert_fingerprint != existing_fp {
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
            }
            ResolvedFreshOrResume::ResumeByKey => {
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
            }
        }

        match existing {
            StoredEscalationEntry::Recorded(recorded) => {
                return serve_recorded_replay(sub, recorded, payload.idempotency_key);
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
            StoredEscalationEntry::InFlight(in_flight) => {
                if state.current_unix_millis < in_flight.lease_expires_at_unix_millis {
                    return Err(build_substitute_error(
                        sub,
                        OperatorEscalationTypedFailure::LiveLeaseConflict {
                            member_identifier: Some(sub.declaration.identifier()),
                        },
                        MemberErrorContext {
                            idempotency_key: payload.idempotency_key,
                            escalated_capability: Some(
                                in_flight.alert_view.diagnostic().failed_capability,
                            ),
                        },
                    ));
                }
                emit_lease_duration_event(
                    sub.timing_policy.lease_duration_millis(),
                    state.current_unix_millis,
                );
                let custodied_commit = CommitAlertContext {
                    idempotency_key: payload.idempotency_key,
                    alert_form: in_flight.alert_form,
                    receipt_form: accepted.emitted_receipt_form,
                    alert_product: in_flight.alert_product.clone(),
                    alert_view: in_flight.alert_view.clone(),
                    alert_fingerprint: in_flight.alert_fingerprint,
                };
                return commit_escalated_incident(sub, state, custodied_commit);
            }
        }
    }

    match resolved {
        ResolvedFreshOrResume::ResumeByKey => Err(build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                source: Box::new(OperatorEscalationSubstituteMemberError::UnknownResumeKey {
                    idempotency_key: payload.idempotency_key,
                }),
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key: payload.idempotency_key,
                escalated_capability: None,
            },
        )),
        ResolvedFreshOrResume::Fresh {
            alert_product,
            alert_view,
            alert_fingerprint,
        } => commit_escalated_incident(
            sub,
            state,
            CommitAlertContext {
                idempotency_key: payload.idempotency_key,
                alert_form: accepted.accepted_alert_form,
                receipt_form: accepted.emitted_receipt_form,
                alert_product,
                alert_view: *alert_view,
                alert_fingerprint,
            },
        ),
    }
}

pub(super) fn escalate_incident_sync(
    sub: &OperatorEscalationPortSubstitute,
    params: EscalateIncidentParams,
    payload: EscalateIncidentPayload,
) -> InternalEscalateReturn {
    let expected_alert_form = params.plan_params.expected_alert_form();
    let member_id = sub.declaration.identifier();
    let key = payload.idempotency_key;
    let span = tracing::info_span!(
        "operator_escalation_substitute_escalate",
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
    let outcome = execute_escalate_locked(sub, &mut guard, params, payload);
    let was_replay = match guard.entries.get(&key) {
        Some(StoredEscalationEntry::Recorded(incident)) => incident.replay_count > 0,
        Some(StoredEscalationEntry::InFlight(_) | StoredEscalationEntry::ObservedFailure(_))
        | None => false,
    };
    drop(guard);
    match &outcome {
        Ok(_) => {
            let record_disposition = if was_replay {
                EscalationRecordDisposition::DeduplicatedReplay
            } else {
                EscalationRecordDisposition::NewlyRecorded
            };
            emit_escalate_success_event(
                duration_millis,
                expected_alert_form,
                member_id,
                record_disposition,
            );
        }
        Err(err) => {
            emit_escalate_error_event(duration_millis, expected_alert_form, member_id, err);
        }
    }
    outcome
}
