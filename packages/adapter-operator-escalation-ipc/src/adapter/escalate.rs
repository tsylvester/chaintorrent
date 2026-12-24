//! `IOperatorEscalationPort::escalate_incident` intake validation, clock sampling, and connect orchestration for [`super::IpcOperatorEscalationAdapter`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams, StageIdempotencyKey,
};
use operator_escalation_port::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationDiagnosticContext,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationDeclarationError,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutput,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::error::{IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcTransportPhase};

use super::escalate_response::{
    AfterConnectParams, DecodedFreshAlert, PreparedInvocation, execute_after_connect,
};
use super::interface::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, InternalEscalationReturn, IpcOperatorEscalationAdapter,
};
use super::telemetry::{
    ClockSampleContext, OutcomeEventContext, elapsed_monotonic_millis, emit_error_outcome_event,
    emit_setting_event, emit_success_outcome_event, sample_monotonic_millis,
    sample_wall_clock_millis, wrap_adapter_error,
};
use super::transport::connect_local_ipc;
use super::wire::{derive_store_stage_key, encode_wire_alert_bytes};

pub(super) fn check_outbound_alert_frame_budget(
    wire_alert_len: usize,
    max_frame_bytes: usize,
    idempotency_key: StageIdempotencyKey,
    diagnostic: &EscalationDiagnosticContext,
) -> InternalEscalationReturn<usize> {
    let checked = ESCALATION_IPC_FRAME_PREFIX_BYTES.checked_add(wire_alert_len);
    match checked {
        Some(encoded_bytes) if encoded_bytes <= max_frame_bytes => Ok(encoded_bytes),
        Some(encoded_bytes) => {
            emit_setting_event(
                "max_alert_frame_bytes",
                u64::try_from(encoded_bytes).unwrap_or(u64::MAX),
            );
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                    encoded_bytes,
                    max_frame_bytes,
                },
                idempotency_key,
                Some(diagnostic.failed_capability),
                Some(diagnostic.durable_job_state),
            ))
        }
        None => {
            emit_setting_event("max_alert_frame_bytes", u64::MAX);
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                    encoded_bytes: usize::MAX,
                    max_frame_bytes,
                },
                idempotency_key,
                Some(diagnostic.failed_capability),
                Some(diagnostic.durable_job_state),
            ))
        }
    }
}

pub(super) async fn execute_escalate_incident(
    adapter: &IpcOperatorEscalationAdapter,
    params: EscalateIncidentParams,
    payload: EscalateIncidentPayload,
) -> InternalEscalationReturn<OperatorEscalationOutput> {
    let expected_alert_form = params.plan_params.expected_alert_form();
    let expected_receipt_form = params.plan_params.expected_receipt_form();
    let received_form = match &payload.envelope {
        OperatorEscalationInvocationEnvelope::Fresh(input) => {
            input.incident_alert.form_descriptor()
        }
        OperatorEscalationInvocationEnvelope::ResumeByKey => expected_alert_form,
    };

    let accepted = match accept_operator_escalation(
        &OperatorEscalationAcceptanceDeps,
        OperatorEscalationAcceptanceParams {
            declaration: adapter.effective_member_declaration.clone(),
            plan_params: params.plan_params,
            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
            finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
            repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
        },
        OperatorEscalationAcceptancePayload {
            incident_alert_form: received_form,
            upstream_descriptors: None,
        },
    ) {
        Ok(ok) => ok,
        Err(_) => {
            let err = Box::new(OperatorEscalationError::new(
                OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                        expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                        received_form,
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    },
                    degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    idempotency_key: Some(payload.idempotency_key),
                    escalated_capability: None,
                },
            ));
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis: 0_u64,
                    alert_form: received_form,
                    receipt_form: expected_receipt_form,
                },
                &err,
            );
            return Err(err);
        }
    };

    let prepared = match payload.envelope {
        OperatorEscalationInvocationEnvelope::Fresh(input) => {
            let alert_view = match input.incident_alert.decode_receipt(
                OperatorEscalationAlertProductReceiptParams {
                    accepted_form: accepted.accepted_alert_form,
                },
            ) {
                Ok(view) => view,
                Err(decode_err) => {
                    if let OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                        actual_bytes,
                        ..
                    } = decode_err
                    {
                        emit_setting_event(
                            "max_operator_escalation_alert_encoded_bytes",
                            u64::try_from(actual_bytes).unwrap_or(u64::MAX),
                        );
                    }
                    let err = wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::ProductCodec {
                            phase: IpcEscalationCallPhase::PreDispatch,
                            source: Box::new(decode_err),
                        },
                        payload.idempotency_key,
                        None,
                        None,
                    );
                    emit_error_outcome_event(
                        OutcomeEventContext {
                            duration_millis: 0_u64,
                            alert_form: received_form,
                            receipt_form: accepted.emitted_receipt_form,
                        },
                        &err,
                    );
                    return Err(err);
                }
            };
            let diag = alert_view.diagnostic();
            let alert_digest = match input.incident_alert.keyed_digest(ProductKeyedDigestParams {
                secret: &adapter.digest_witness.key_secret,
                digest_key: &adapter.digest_witness.digest_key,
                context: &adapter.digest_witness.transcript_context,
            }) {
                Ok(d) => d,
                Err(digest_err) => {
                    let err = wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::ProductCodec {
                            phase: IpcEscalationCallPhase::PreDispatch,
                            source: Box::new(digest_err),
                        },
                        payload.idempotency_key,
                        Some(diag.failed_capability),
                        Some(diag.durable_job_state),
                    );
                    emit_error_outcome_event(
                        OutcomeEventContext {
                            duration_millis: 0_u64,
                            alert_form: received_form,
                            receipt_form: accepted.emitted_receipt_form,
                        },
                        &err,
                    );
                    return Err(err);
                }
            };
            let alert_fingerprint =
                match InputFingerprint::try_new(InputFingerprintConstructorParams {
                    digest: alert_digest,
                }) {
                    Ok(fp) => fp,
                    Err(prim_err) => {
                        let err = wrap_adapter_error(
                            IpcOperatorEscalationErrorCause::ProductCodec {
                                phase: IpcEscalationCallPhase::PreDispatch,
                                source: Box::new(
                                    OperatorEscalationDeclarationError::IdempotencyPrimitive(
                                        prim_err,
                                    ),
                                ),
                            },
                            payload.idempotency_key,
                            Some(diag.failed_capability),
                            Some(diag.durable_job_state),
                        );
                        emit_error_outcome_event(
                            OutcomeEventContext {
                                duration_millis: 0_u64,
                                alert_form: received_form,
                                receipt_form: accepted.emitted_receipt_form,
                            },
                            &err,
                        );
                        return Err(err);
                    }
                };
            let wire_alert_bytes =
                encode_wire_alert_bytes(accepted.accepted_alert_form, &alert_view);
            if let Err(err) = check_outbound_alert_frame_budget(
                wire_alert_bytes.len(),
                adapter.declaration.settings().max_alert_frame_bytes(),
                payload.idempotency_key,
                diag,
            ) {
                emit_error_outcome_event(
                    OutcomeEventContext {
                        duration_millis: 0_u64,
                        alert_form: received_form,
                        receipt_form: accepted.emitted_receipt_form,
                    },
                    &err,
                );
                return Err(err);
            }
            let expected_receipt_key = if accepted
                .emitted_receipt_form
                .incident_kind()
                .admits_idempotency_scope(payload.idempotency_key.scope_kind())
            {
                payload.idempotency_key
            } else {
                diag.idempotency_key
            };
            PreparedInvocation::Fresh(Box::new(DecodedFreshAlert {
                alert_digest,
                alert_fingerprint,
                wire_alert_bytes,
                expected_receipt_key,
                escalated_capability: diag.failed_capability,
                durable_job_state: diag.durable_job_state,
            }))
        }
        OperatorEscalationInvocationEnvelope::ResumeByKey => PreparedInvocation::ResumeByKey,
    };

    let (cap_opt, job_opt) = match &prepared {
        PreparedInvocation::Fresh(fresh) => (
            Some(fresh.escalated_capability),
            Some(fresh.durable_job_state),
        ),
        PreparedInvocation::ResumeByKey => (None, None),
    };
    let clock_ctx = ClockSampleContext {
        idempotency_key: payload.idempotency_key,
        phase: IpcEscalationCallPhase::PreDispatch,
        escalated_capability: cap_opt,
        durable_job_state: job_opt,
    };
    let started_monotonic_millis = match sample_monotonic_millis(&adapter.clock, &clock_ctx).await {
        Ok(m) => m,
        Err(err) => {
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis: 0_u64,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                &err,
            );
            return Err(err);
        }
    };
    let started_wall_unix_millis = match sample_wall_clock_millis(&adapter.clock, &clock_ctx).await
    {
        Ok(w) => w,
        Err(err) => {
            let duration_millis = elapsed_monotonic_millis(
                &adapter.clock,
                payload.idempotency_key,
                started_monotonic_millis,
            )
            .await;
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                &err,
            );
            return Err(err);
        }
    };

    let settings = adapter.declaration.settings();
    let mut stream = match connect_local_ipc(
        settings.sink_endpoint(),
        settings.call_deadline(),
        settings.call_deadline_millis(),
        IpcTransportPhase::ConnectBeforeTransmit,
    )
    .await
    {
        Ok(s) => s,
        Err(cause) => {
            let err = wrap_adapter_error(cause, payload.idempotency_key, cap_opt, job_opt);
            let duration_millis = elapsed_monotonic_millis(
                &adapter.clock,
                payload.idempotency_key,
                started_monotonic_millis,
            )
            .await;
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                &err,
            );
            return Err(err);
        }
    };

    let store_stage_key = match derive_store_stage_key(payload.idempotency_key) {
        Ok(k) => k,
        Err(cause) => {
            let err = wrap_adapter_error(cause, payload.idempotency_key, cap_opt, job_opt);
            let duration_millis = elapsed_monotonic_millis(
                &adapter.clock,
                payload.idempotency_key,
                started_monotonic_millis,
            )
            .await;
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                &err,
            );
            return Err(err);
        }
    };

    let outcome = execute_after_connect(
        adapter,
        &mut stream,
        AfterConnectParams {
            idempotency_key: payload.idempotency_key,
            store_stage_key,
            accepted_alert_form: accepted.accepted_alert_form,
            emitted_receipt_form: accepted.emitted_receipt_form,
            started_wall_unix_millis,
            prepared,
        },
    )
    .await;

    let duration_millis = elapsed_monotonic_millis(
        &adapter.clock,
        payload.idempotency_key,
        started_monotonic_millis,
    )
    .await;
    match outcome {
        Ok((output, disposition)) => {
            emit_success_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                Some(disposition),
            );
            Ok(output)
        }
        Err(err) => {
            emit_error_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                &err,
            );
            Err(err)
        }
    }
}
