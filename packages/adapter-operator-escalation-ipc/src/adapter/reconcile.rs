//! `IOperatorEscalationPort::reconcile_incident` implementation for [`super::IpcOperatorEscalationAdapter`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, ObservedSettlementFactKind,
};
use operator_escalation_port::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationRecordDisposition, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationDeclarationError,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    ReconcileIncidentOutput, ReconcileIncidentParams, ReconcileIncidentPayload,
};

use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcReceiptMismatchKind,
    IpcTransportPhase,
};

use super::escalate::check_outbound_alert_frame_budget;
use super::interface::{
    InternalEscalationReturn, IpcOperatorEscalationAdapter, IpcWireOperation, IpcWireResponseStatus,
};
use super::receipt_slot::decode_receipt_v1_bytes;
use super::telemetry::{
    ClockSampleContext, OutcomeEventContext, build_replayed_observed_failure,
    elapsed_monotonic_millis, emit_error_outcome_event, emit_setting_event,
    emit_success_outcome_event, sample_monotonic_millis, sample_wall_clock_millis,
    wrap_adapter_error,
};
use super::transport::{ExchangeFramesParams, connect_local_ipc, exchange_frames_with_deadline};
use super::wire::{IpcRequestHeaderParams, encode_request_header, encode_wire_alert_bytes};

pub(super) async fn execute_reconcile_incident(
    adapter: &IpcOperatorEscalationAdapter,
    params: ReconcileIncidentParams,
    payload: ReconcileIncidentPayload,
) -> InternalEscalationReturn<ReconcileIncidentOutput> {
    let expected_alert_form = params.plan_params.expected_alert_form();
    let expected_receipt_form = params.plan_params.expected_receipt_form();
    let received_form = payload.retry_alert.as_ref().map_or(
        expected_alert_form,
        OperatorEscalationAlertProduct::form_descriptor,
    );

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

    let (wire_alert_bytes, cap_opt, job_opt) = match payload.retry_alert {
        None => (None, None, None),
        Some(ref alert_product) => {
            let alert_view =
                match alert_product.decode_receipt(OperatorEscalationAlertProductReceiptParams {
                    accepted_form: accepted.accepted_alert_form,
                }) {
                    Ok(v) => v,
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
            let incident_kind = accepted.emitted_receipt_form.incident_kind();
            if !incident_kind.admits_idempotency_scope(payload.idempotency_key.scope_kind()) {
                let err = wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::PreDispatch,
                        source: Box::new(
                            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                                incident_kind,
                                scope_kind: payload.idempotency_key.scope_kind(),
                            },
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
            let wire_bytes = encode_wire_alert_bytes(accepted.accepted_alert_form, &alert_view);
            if let Err(err) = check_outbound_alert_frame_budget(
                wire_bytes.len(),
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
            (
                Some(wire_bytes),
                Some(diag.failed_capability),
                Some(diag.durable_job_state),
            )
        }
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
    let dispatched_at_unix_millis = match sample_wall_clock_millis(&adapter.clock, &clock_ctx).await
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

    let has_retry_alert = wire_alert_bytes.is_some();
    let operation = if has_retry_alert {
        IpcWireOperation::ReconcileRetry
    } else {
        IpcWireOperation::ReconcileProbe
    };
    let header = encode_request_header(&IpcRequestHeaderParams {
        operation,
        alert_form: accepted.accepted_alert_form,
        idempotency_key: payload.idempotency_key,
        fencing_token: payload.fencing_token,
        alert_fingerprint: Some(payload.expected_alert_fingerprint),
        dispatched_at_unix_millis,
        has_alert_frame: has_retry_alert,
    });
    let exchange_res = exchange_frames_with_deadline(
        &mut stream,
        ExchangeFramesParams {
            header: &header,
            alert_bytes: wire_alert_bytes.as_deref(),
            max_receipt_frame_bytes: settings.max_receipt_frame_bytes(),
            call_deadline: settings.call_deadline(),
            call_deadline_millis: settings.call_deadline_millis(),
        },
    )
    .await;

    let response = match exchange_res {
        Ok(resp) => resp,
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

    let outcome = interpret_reconcile_response(
        &payload,
        accepted.emitted_receipt_form,
        has_retry_alert,
        cap_opt,
        job_opt,
        response,
    );
    let duration_millis = elapsed_monotonic_millis(
        &adapter.clock,
        payload.idempotency_key,
        started_monotonic_millis,
    )
    .await;
    match outcome {
        Ok((output, record_disposition)) => {
            emit_success_outcome_event(
                OutcomeEventContext {
                    duration_millis,
                    alert_form: received_form,
                    receipt_form: accepted.emitted_receipt_form,
                },
                record_disposition,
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

fn interpret_reconcile_response(
    payload: &ReconcileIncidentPayload,
    expected_receipt_form: operator_escalation_port::declaration::OperatorEscalationReceiptFormDescriptor,
    has_retry_alert: bool,
    cap_opt: Option<operator_escalation_port::declaration::EscalatedCapabilityKind>,
    job_opt: Option<operator_escalation_port::declaration::EscalatedDurableJobState>,
    response: super::interface::IpcWireResponse,
) -> InternalEscalationReturn<(ReconcileIncidentOutput, Option<EscalationRecordDisposition>)> {
    match response.status {
        IpcWireResponseStatus::AbsentOnProbe => {
            if has_retry_alert {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::InFlightDispatch,
                        source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
                    },
                    payload.idempotency_key,
                    cap_opt,
                    job_opt,
                ));
            }
            Ok((
                ReconcileIncidentOutput {
                    recorded_receipt: None,
                },
                None,
            ))
        }
        IpcWireResponseStatus::ReceiptRecorded
        | IpcWireResponseStatus::PostSettlementNotificationFailed => {
            let Some(raw_receipt) = response.receipt_bytes.as_deref() else {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::InFlightDispatch,
                        source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
                    },
                    payload.idempotency_key,
                    cap_opt,
                    job_opt,
                ));
            };
            let (product, view) =
                decode_receipt_v1_bytes(raw_receipt, IpcEscalationCallPhase::InFlightDispatch)
                    .map_err(|cause| {
                        wrap_adapter_error(cause, payload.idempotency_key, cap_opt, job_opt)
                    })?;
            if product.form_descriptor() != expected_receipt_form {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                        mismatch_kind: IpcReceiptMismatchKind::FormDescriptor,
                        expected_form: expected_receipt_form,
                    },
                    payload.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            if view.idempotency_key != payload.idempotency_key {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                        mismatch_kind: IpcReceiptMismatchKind::IdempotencyKey,
                        expected_form: expected_receipt_form,
                    },
                    payload.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            if view.alert_fingerprint != payload.expected_alert_fingerprint {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                        mismatch_kind: IpcReceiptMismatchKind::AlertFingerprint,
                        expected_form: expected_receipt_form,
                    },
                    payload.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            let token_valid = match view.record_disposition {
                EscalationRecordDisposition::NewlyRecorded => {
                    has_retry_alert && view.fencing_token == payload.fencing_token
                }
                EscalationRecordDisposition::DeduplicatedReplay => {
                    view.fencing_token <= payload.fencing_token
                }
            };
            if !token_valid {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                        mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                        expected_form: expected_receipt_form,
                    },
                    payload.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            if response.status == IpcWireResponseStatus::PostSettlementNotificationFailed {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
                    payload.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            Ok((
                ReconcileIncidentOutput {
                    recorded_receipt: Some(product),
                },
                Some(view.record_disposition),
            ))
        }
        IpcWireResponseStatus::SupersededReconcileToken => {
            let active_token = FencingToken::try_new(FencingTokenConstructorParams {
                sequence: response.auxiliary_u64,
            })
            .map_err(|err| {
                wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ProductCodec {
                        phase: IpcEscalationCallPhase::InFlightDispatch,
                        source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
                            err,
                        )),
                    },
                    payload.idempotency_key,
                    cap_opt,
                    job_opt,
                )
            })?;
            if active_token <= payload.fencing_token {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                        mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                        expected_form: expected_receipt_form,
                    },
                    payload.idempotency_key,
                    cap_opt,
                    job_opt,
                ));
            }
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                    presented_token: payload.fencing_token,
                    active_token,
                },
                payload.idempotency_key,
                cap_opt,
                job_opt,
            ))
        }
        IpcWireResponseStatus::SinkPolicyRejected => Err(wrap_adapter_error(
            IpcOperatorEscalationErrorCause::SinkPolicyRejected,
            payload.idempotency_key,
            cap_opt,
            job_opt,
        )),
        IpcWireResponseStatus::KeyPayloadMismatch => Err(Box::new(OperatorEscalationError::new(
            OperatorEscalationErrorParams {
                failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                },
                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                idempotency_key: Some(payload.idempotency_key),
                escalated_capability: cap_opt,
            },
        ))),
        IpcWireResponseStatus::ObservedRejectionSettled => {
            let fact_kind =
                ObservedSettlementFactKind::from_tag(response.detail_code).map_err(|err| {
                    wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::ProductCodec {
                            phase: IpcEscalationCallPhase::InFlightDispatch,
                            source: Box::new(
                                OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
                            ),
                        },
                        payload.idempotency_key,
                        cap_opt,
                        job_opt,
                    )
                })?;
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::ObservedRejectionSettled { fact_kind },
                payload.idempotency_key,
                cap_opt,
                job_opt,
            ))
        }
        IpcWireResponseStatus::ReplayedObservedRejection => {
            let fact_kind =
                ObservedSettlementFactKind::from_tag(response.detail_code).map_err(|err| {
                    wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::ProductCodec {
                            phase: IpcEscalationCallPhase::InFlightDispatch,
                            source: Box::new(
                                OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
                            ),
                        },
                        payload.idempotency_key,
                        cap_opt,
                        job_opt,
                    )
                })?;
            let observed_ts = response
                .auxiliary_u64
                .max(payload.idempotency_key.issued_at_unix_millis());
            Err(build_replayed_observed_failure(
                payload.idempotency_key,
                payload.fencing_token,
                fact_kind,
                observed_ts,
                IpcEscalationCallPhase::InFlightDispatch,
                cap_opt,
                job_opt,
            ))
        }
    }
}
