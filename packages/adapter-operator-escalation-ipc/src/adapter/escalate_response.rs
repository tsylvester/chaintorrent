//! Post-connect `escalate_incident` dispatch, sink receipt verification, and settlement orchestration for [`super::escalate`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptView, OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::OperatorEscalationOutput;

use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcReceiptMismatchKind,
    IpcTransportPhase,
};

use super::escalate_store::{
    AcquireLeaseParams, AcquireOutcome, ResumeOutcome, SettleObservedRejectionParams,
    SettleReceiptOutcomeParams, StoreDiagnosticContext, acquire_stage_lease, resume_stage_by_key,
    settle_observed_rejection, settle_receipt_outcome,
};
use super::interface::{
    InternalEscalationReturn, IpcOperatorEscalationAdapter, IpcWireOperation, IpcWireResponse,
    IpcWireResponseStatus,
};
use super::receipt_slot::{
    DecodeSettledReplayParams, decode_receipt_v1_bytes, decode_settled_stage_replay,
};
use super::telemetry::{build_replayed_observed_failure, emit_setting_event, wrap_adapter_error};
use super::transport::{
    ExchangeFramesParams, LocalIpcStream, connect_local_ipc, exchange_frames_with_deadline,
};
use super::wire::{IpcRequestHeaderParams, encode_request_header};

pub(super) struct DecodedFreshAlert {
    pub(super) alert_digest: KeyedDigest,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) wire_alert_bytes: Vec<u8>,
    pub(super) expected_receipt_key: StageIdempotencyKey,
    pub(super) escalated_capability: EscalatedCapabilityKind,
    pub(super) durable_job_state: EscalatedDurableJobState,
}

pub(super) enum PreparedInvocation {
    Fresh(Box<DecodedFreshAlert>),
    ResumeByKey,
}

pub(super) struct AfterConnectParams {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) store_stage_key: StageIdempotencyKey,
    pub(super) accepted_alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) emitted_receipt_form: OperatorEscalationReceiptFormDescriptor,
    pub(super) started_wall_unix_millis: u64,
    pub(super) prepared: PreparedInvocation,
}

struct VerifiedReceiptContext {
    expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    expected_receipt_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    expected_fingerprint: Option<InputFingerprint>,
    diag: StoreDiagnosticContext,
}

struct SinkOutcomeSettlementContext {
    store_stage_key: StageIdempotencyKey,
    expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    expected_receipt_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    expected_fingerprint: Option<InputFingerprint>,
    diag: StoreDiagnosticContext,
}

fn empty_in_flight_codec_error(diag: &StoreDiagnosticContext) -> Box<OperatorEscalationError> {
    wrap_adapter_error(
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        },
        diag.idempotency_key,
        diag.escalated_capability,
        diag.durable_job_state,
    )
}

fn receipt_mismatch_error(
    ctx: &VerifiedReceiptContext,
    mismatch_kind: IpcReceiptMismatchKind,
) -> Box<OperatorEscalationError> {
    wrap_adapter_error(
        IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
            mismatch_kind,
            expected_form: ctx.expected_receipt_form,
        },
        ctx.diag.idempotency_key,
        ctx.diag.escalated_capability,
        ctx.diag.durable_job_state,
    )
}

fn verify_sink_receipt_for_escalate(
    ctx: &VerifiedReceiptContext,
    receipt_bytes: Option<&[u8]>,
) -> InternalEscalationReturn<(
    OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptView,
)> {
    let Some(raw) = receipt_bytes else {
        return Err(empty_in_flight_codec_error(&ctx.diag));
    };
    let (product, view) = decode_receipt_v1_bytes(raw, IpcEscalationCallPhase::InFlightDispatch)
        .map_err(|cause| {
            wrap_adapter_error(
                cause,
                ctx.diag.idempotency_key,
                ctx.diag.escalated_capability,
                ctx.diag.durable_job_state,
            )
        })?;
    if product.form_descriptor() != ctx.expected_receipt_form {
        return Err(receipt_mismatch_error(
            ctx,
            IpcReceiptMismatchKind::FormDescriptor,
        ));
    }
    if view.idempotency_key != ctx.expected_receipt_key {
        return Err(receipt_mismatch_error(
            ctx,
            IpcReceiptMismatchKind::IdempotencyKey,
        ));
    }
    let token_valid = match view.record_disposition {
        EscalationRecordDisposition::NewlyRecorded => {
            view.fencing_token == ctx.active_fencing_token
        }
        EscalationRecordDisposition::DeduplicatedReplay => {
            view.fencing_token <= ctx.active_fencing_token
        }
    };
    if !token_valid {
        return Err(receipt_mismatch_error(
            ctx,
            IpcReceiptMismatchKind::FencingToken,
        ));
    }
    if let Some(expected_fp) = ctx.expected_fingerprint
        && view.alert_fingerprint != expected_fp
    {
        return Err(receipt_mismatch_error(
            ctx,
            IpcReceiptMismatchKind::AlertFingerprint,
        ));
    }
    Ok((product, view))
}

async fn handle_sink_response_and_settle(
    adapter: &IpcOperatorEscalationAdapter,
    ctx: SinkOutcomeSettlementContext,
    response: IpcWireResponse,
) -> InternalEscalationReturn<(OperatorEscalationOutput, EscalationRecordDisposition)> {
    match response.status {
        IpcWireResponseStatus::ReceiptRecorded
        | IpcWireResponseStatus::PostSettlementNotificationFailed => {
            let (product, view) = verify_sink_receipt_for_escalate(
                &VerifiedReceiptContext {
                    expected_receipt_form: ctx.expected_receipt_form,
                    expected_receipt_key: ctx.expected_receipt_key,
                    active_fencing_token: ctx.active_fencing_token,
                    expected_fingerprint: ctx.expected_fingerprint,
                    diag: ctx.diag,
                },
                response.receipt_bytes.as_deref(),
            )?;
            settle_receipt_outcome(
                adapter,
                SettleReceiptOutcomeParams {
                    store_stage_key: ctx.store_stage_key,
                    fencing_token: ctx.active_fencing_token,
                    alert_fingerprint: view.alert_fingerprint,
                    receipt_form: ctx.expected_receipt_form,
                    receipt_view: &view,
                    diag: StoreDiagnosticContext {
                        idempotency_key: ctx.diag.idempotency_key,
                        escalated_capability: Some(view.failed_capability),
                        durable_job_state: Some(view.durable_job_state),
                    },
                },
            )
            .await?;
            adapter.evict_pending_alert(ctx.store_stage_key);
            if response.status == IpcWireResponseStatus::PostSettlementNotificationFailed {
                return Err(wrap_adapter_error(
                    IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
                    ctx.diag.idempotency_key,
                    Some(view.failed_capability),
                    Some(view.durable_job_state),
                ));
            }
            Ok((
                OperatorEscalationOutput {
                    acknowledgement_receipt: product,
                },
                view.record_disposition,
            ))
        }
        IpcWireResponseStatus::SinkPolicyRejected => {
            adapter.evict_pending_alert(ctx.store_stage_key);
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::SinkPolicyRejected,
                ctx.diag.idempotency_key,
                ctx.diag.escalated_capability,
                ctx.diag.durable_job_state,
            ))
        }
        IpcWireResponseStatus::KeyPayloadMismatch => {
            adapter.evict_pending_alert(ctx.store_stage_key);
            Err(Box::new(OperatorEscalationError::new(
                OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    },
                    degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    idempotency_key: Some(ctx.diag.idempotency_key),
                    escalated_capability: ctx.diag.escalated_capability,
                },
            )))
        }
        IpcWireResponseStatus::ObservedRejectionSettled
        | IpcWireResponseStatus::ReplayedObservedRejection => {
            let fact_kind =
                ObservedSettlementFactKind::from_tag(response.detail_code).map_err(|err| {
                    wrap_adapter_error(
                        IpcOperatorEscalationErrorCause::ProductCodec {
                            phase: IpcEscalationCallPhase::InFlightDispatch,
                            source: Box::new(
                                OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
                            ),
                        },
                        ctx.diag.idempotency_key,
                        ctx.diag.escalated_capability,
                        ctx.diag.durable_job_state,
                    )
                })?;
            let Some(alert_fingerprint) = ctx.expected_fingerprint else {
                return Err(empty_in_flight_codec_error(&ctx.diag));
            };
            let observed_ts = response
                .auxiliary_u64
                .max(ctx.diag.idempotency_key.issued_at_unix_millis());
            settle_observed_rejection(
                adapter,
                SettleObservedRejectionParams {
                    store_stage_key: ctx.store_stage_key,
                    fencing_token: ctx.active_fencing_token,
                    alert_fingerprint,
                    fact_kind,
                    observed_at_unix_millis: observed_ts,
                    diag: ctx.diag,
                },
            )
            .await?;
            adapter.evict_pending_alert(ctx.store_stage_key);
            if response.status == IpcWireResponseStatus::ReplayedObservedRejection {
                return Err(build_replayed_observed_failure(
                    ctx.diag.idempotency_key,
                    ctx.active_fencing_token,
                    fact_kind,
                    observed_ts,
                    IpcEscalationCallPhase::PostSettlement,
                    ctx.diag.escalated_capability,
                    ctx.diag.durable_job_state,
                ));
            }
            Err(wrap_adapter_error(
                IpcOperatorEscalationErrorCause::ObservedRejectionSettled { fact_kind },
                ctx.diag.idempotency_key,
                ctx.diag.escalated_capability,
                ctx.diag.durable_job_state,
            ))
        }
        IpcWireResponseStatus::AbsentOnProbe | IpcWireResponseStatus::SupersededReconcileToken => {
            Err(empty_in_flight_codec_error(&ctx.diag))
        }
    }
}

async fn exchange_for_adapter(
    adapter: &IpcOperatorEscalationAdapter,
    stream: &mut LocalIpcStream,
    header_params: &IpcRequestHeaderParams,
    alert_bytes: Option<&[u8]>,
    diag: &StoreDiagnosticContext,
) -> InternalEscalationReturn<IpcWireResponse> {
    let settings = adapter.declaration.settings();
    let header = encode_request_header(header_params);
    exchange_frames_with_deadline(
        stream,
        ExchangeFramesParams {
            header: &header,
            alert_bytes,
            max_receipt_frame_bytes: settings.max_receipt_frame_bytes(),
            call_deadline: settings.call_deadline(),
            call_deadline_millis: settings.call_deadline_millis(),
        },
    )
    .await
    .map_err(|cause| {
        wrap_adapter_error(
            cause,
            diag.idempotency_key,
            diag.escalated_capability,
            diag.durable_job_state,
        )
    })
}

fn finish_settled_replay(
    adapter: &IpcOperatorEscalationAdapter,
    store_stage_key: StageIdempotencyKey,
    decode_params: DecodeSettledReplayParams,
    settled: idempotency_store_port::port::SettledStageReplay,
) -> InternalEscalationReturn<(OperatorEscalationOutput, EscalationRecordDisposition)> {
    let receipt = decode_settled_stage_replay(decode_params, settled)?;
    adapter.evict_pending_alert(store_stage_key);
    Ok((
        OperatorEscalationOutput {
            acknowledgement_receipt: receipt,
        },
        EscalationRecordDisposition::DeduplicatedReplay,
    ))
}

pub(super) async fn execute_after_connect(
    adapter: &IpcOperatorEscalationAdapter,
    stream: &mut LocalIpcStream,
    params: AfterConnectParams,
) -> InternalEscalationReturn<(OperatorEscalationOutput, EscalationRecordDisposition)> {
    let lease_duration_millis = adapter
        .declaration
        .idempotency_store_selection()
        .timing_policy()
        .lease_duration_millis();
    match params.prepared {
        PreparedInvocation::Fresh(fresh) => {
            let diag = StoreDiagnosticContext {
                idempotency_key: params.idempotency_key,
                escalated_capability: Some(fresh.escalated_capability),
                durable_job_state: Some(fresh.durable_job_state),
            };
            let acquired = acquire_stage_lease(
                adapter,
                AcquireLeaseParams {
                    store_stage_key: params.store_stage_key,
                    alert_digest: fresh.alert_digest,
                    alert_fingerprint: fresh.alert_fingerprint,
                    started_wall_unix_millis: params.started_wall_unix_millis,
                    diag,
                },
            )
            .await?;

            match acquired {
                AcquireOutcome::SettledReplay(settled) => finish_settled_replay(
                    adapter,
                    params.store_stage_key,
                    DecodeSettledReplayParams {
                        idempotency_key: params.idempotency_key,
                        expected_alert_form: params.accepted_alert_form,
                        expected_receipt_form: params.emitted_receipt_form,
                        is_resume_by_key: false,
                    },
                    *settled,
                ),
                AcquireOutcome::LeaseGranted(grant) => {
                    if grant.previous_lapsed_token.is_some() {
                        emit_setting_event(
                            "timing_policy.lease_duration_millis",
                            lease_duration_millis,
                        );
                    }
                    adapter.cache_pending_alert(
                        params.store_stage_key,
                        params.accepted_alert_form,
                        fresh.alert_fingerprint,
                        fresh.wire_alert_bytes.clone(),
                    );
                    let header_params = IpcRequestHeaderParams {
                        operation: IpcWireOperation::EscalateFresh,
                        alert_form: params.accepted_alert_form,
                        idempotency_key: params.idempotency_key,
                        fencing_token: grant.active_fencing_token,
                        alert_fingerprint: Some(fresh.alert_fingerprint),
                        dispatched_at_unix_millis: params.started_wall_unix_millis,
                        has_alert_frame: true,
                    };
                    let response = exchange_for_adapter(
                        adapter,
                        stream,
                        &header_params,
                        Some(&fresh.wire_alert_bytes),
                        &diag,
                    )
                    .await?;
                    handle_sink_response_and_settle(
                        adapter,
                        SinkOutcomeSettlementContext {
                            store_stage_key: params.store_stage_key,
                            expected_receipt_form: params.emitted_receipt_form,
                            expected_receipt_key: fresh.expected_receipt_key,
                            active_fencing_token: grant.active_fencing_token,
                            expected_fingerprint: Some(fresh.alert_fingerprint),
                            diag,
                        },
                        response,
                    )
                    .await
                }
            }
        }
        PreparedInvocation::ResumeByKey => {
            let diag = StoreDiagnosticContext {
                idempotency_key: params.idempotency_key,
                escalated_capability: None,
                durable_job_state: None,
            };
            let resumed = resume_stage_by_key(
                adapter,
                params.store_stage_key,
                params.started_wall_unix_millis,
                &diag,
            )
            .await?;

            match resumed {
                ResumeOutcome::SettledReplay(settled) => finish_settled_replay(
                    adapter,
                    params.store_stage_key,
                    DecodeSettledReplayParams {
                        idempotency_key: params.idempotency_key,
                        expected_alert_form: params.accepted_alert_form,
                        expected_receipt_form: params.emitted_receipt_form,
                        is_resume_by_key: true,
                    },
                    *settled,
                ),
                ResumeOutcome::LiveLeaseConflict {
                    active_fencing_token,
                    conflict_error,
                } => {
                    let cached_fp = adapter
                        .get_pending_alert(params.store_stage_key)
                        .map(|(_, fp, _)| fp);
                    let probe_header = IpcRequestHeaderParams {
                        operation: IpcWireOperation::ReconcileProbe,
                        alert_form: params.accepted_alert_form,
                        idempotency_key: params.idempotency_key,
                        fencing_token: active_fencing_token,
                        alert_fingerprint: cached_fp,
                        dispatched_at_unix_millis: params.started_wall_unix_millis,
                        has_alert_frame: false,
                    };
                    let Ok(probe_resp) =
                        exchange_for_adapter(adapter, stream, &probe_header, None, &diag).await
                    else {
                        return Err(conflict_error);
                    };
                    if probe_resp.status == IpcWireResponseStatus::ReceiptRecorded {
                        return handle_sink_response_and_settle(
                            adapter,
                            SinkOutcomeSettlementContext {
                                store_stage_key: params.store_stage_key,
                                expected_receipt_form: params.emitted_receipt_form,
                                expected_receipt_key: params.idempotency_key,
                                active_fencing_token,
                                expected_fingerprint: cached_fp,
                                diag,
                            },
                            probe_resp,
                        )
                        .await;
                    }
                    Err(conflict_error)
                }
                ResumeOutcome::ReclaimedInFlight(reclaimed) => {
                    emit_setting_event(
                        "timing_policy.lease_duration_millis",
                        lease_duration_millis,
                    );
                    let recorded_fp = reclaimed.recorded_fingerprint.composite_fingerprint();
                    let probe_header = IpcRequestHeaderParams {
                        operation: IpcWireOperation::ReconcileProbe,
                        alert_form: params.accepted_alert_form,
                        idempotency_key: params.idempotency_key,
                        fencing_token: reclaimed.active_fencing_token,
                        alert_fingerprint: Some(recorded_fp),
                        dispatched_at_unix_millis: params.started_wall_unix_millis,
                        has_alert_frame: false,
                    };
                    let probe_resp =
                        exchange_for_adapter(adapter, stream, &probe_header, None, &diag).await?;
                    if probe_resp.status != IpcWireResponseStatus::AbsentOnProbe {
                        return handle_sink_response_and_settle(
                            adapter,
                            SinkOutcomeSettlementContext {
                                store_stage_key: params.store_stage_key,
                                expected_receipt_form: params.emitted_receipt_form,
                                expected_receipt_key: params.idempotency_key,
                                active_fencing_token: reclaimed.active_fencing_token,
                                expected_fingerprint: Some(recorded_fp),
                                diag,
                            },
                            probe_resp,
                        )
                        .await;
                    }

                    let Some((cached_form, cached_fp, wire_alert_bytes)) =
                        adapter.get_pending_alert(params.store_stage_key)
                    else {
                        return Err(empty_in_flight_codec_error(&diag));
                    };
                    if cached_form != params.accepted_alert_form {
                        return Err(Box::new(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                                    received_form: params.accepted_alert_form,
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(params.idempotency_key),
                                escalated_capability: None,
                            },
                        )));
                    }

                    let settings = adapter.declaration.settings();
                    let mut retry_stream = connect_local_ipc(
                        settings.sink_endpoint(),
                        settings.call_deadline(),
                        settings.call_deadline_millis(),
                        IpcTransportPhase::ActiveFrameExchange,
                    )
                    .await
                    .map_err(|cause| {
                        wrap_adapter_error(cause, params.idempotency_key, None, None)
                    })?;
                    let retry_header = IpcRequestHeaderParams {
                        operation: IpcWireOperation::EscalateFresh,
                        alert_form: params.accepted_alert_form,
                        idempotency_key: params.idempotency_key,
                        fencing_token: reclaimed.active_fencing_token,
                        alert_fingerprint: Some(cached_fp),
                        dispatched_at_unix_millis: params.started_wall_unix_millis,
                        has_alert_frame: true,
                    };
                    let retry_resp = exchange_for_adapter(
                        adapter,
                        &mut retry_stream,
                        &retry_header,
                        Some(&wire_alert_bytes),
                        &diag,
                    )
                    .await?;
                    handle_sink_response_and_settle(
                        adapter,
                        SinkOutcomeSettlementContext {
                            store_stage_key: params.store_stage_key,
                            expected_receipt_form: params.emitted_receipt_form,
                            expected_receipt_key: params.idempotency_key,
                            active_fencing_token: reclaimed.active_fencing_token,
                            expected_fingerprint: Some(cached_fp),
                            diag,
                        },
                        retry_resp,
                    )
                    .await
                }
            }
        }
    }
}
