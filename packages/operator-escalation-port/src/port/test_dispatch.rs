//! Unit tests proving [`super::IOperatorEscalationPort`] `dyn` `Send + Sync` dispatch across fresh escalation, key-only resumption, and lease-fenced reconciliation (`XA-04@v2`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementOutcome, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};

use crate::declaration::{
    CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationIdentifier,
    OperatorEscalationInputSlot, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParamsOverrides, OperatorEscalationReceiptView,
    OperatorRecoveryAction, build_operator_escalation_receipt_product_receipt_params,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
};

use super::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentParamsOverrides,
    EscalateIncidentPayload, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInvocationEnvelope, OperatorEscalationOutput, ReconcileIncidentFuture,
    ReconcileIncidentOutput, ReconcileIncidentParams, ReconcileIncidentParamsOverrides,
    ReconcileIncidentPayload, ReconcileIncidentPayloadOverrides, build_escalate_incident_params,
    build_escalate_incident_payload, build_reconcile_incident_params,
    build_reconcile_incident_payload,
};

pub(super) const PROBE_CLOCK_UNIX_MILLIS: u64 = 1_700_000_010_000;

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let ready = match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready.expect("in-memory probe future resolves synchronously")
}

pub(super) fn probe_error(
    failure: OperatorEscalationTypedFailure,
    degraded_dependency: DegradedDependencyKind,
    idempotency_key: StageIdempotencyKey,
    escalated_capability: Option<EscalatedCapabilityKind>,
) -> OperatorEscalationError {
    OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure,
        degraded_dependency,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(idempotency_key),
        escalated_capability,
    })
}

fn decode_probe_alert(
    alert: &crate::declaration::OperatorEscalationAlertProduct,
    expected_alert_form: OperatorEscalationAlertFormDescriptor,
    idempotency_key: StageIdempotencyKey,
) -> Result<crate::declaration::EscalationDiagnosticContext, Box<OperatorEscalationError>> {
    let received_form = alert.form_descriptor();
    if received_form != expected_alert_form {
        return Err(Box::new(probe_error(
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            DegradedDependencyKind::LocalIpcChannel,
            idempotency_key,
            None,
        )));
    }
    let decoded = alert
        .decode_receipt(OperatorEscalationAlertProductReceiptParams {
            accepted_form: expected_alert_form,
        })
        .map_err(|err| {
            Box::new(probe_error(
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::ValueRefusal,
                    source: Box::new(err),
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                },
                DegradedDependencyKind::LocalIpcChannel,
                idempotency_key,
                None,
            ))
        })?;
    Ok(*decoded.diagnostic())
}

fn encode_probe_receipt(
    form_descriptor: crate::declaration::OperatorEscalationReceiptFormDescriptor,
    view: OperatorEscalationReceiptView,
) -> OperatorEscalationReceiptProduct {
    OperatorEscalationReceiptProduct::try_new(OperatorEscalationReceiptProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("probe receipt view satisfies expected_receipt_form invariants")
}

pub(super) fn key_with_correlation(fill_byte: u8) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([fill_byte; CORRELATION_ID_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    })
}

fn key_payload_mismatch(
    idempotency_key: StageIdempotencyKey,
    failed_capability: EscalatedCapabilityKind,
) -> OperatorEscalationError {
    probe_error(
        OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        idempotency_key,
        Some(failed_capability),
    )
}

fn fresh_receipt_view(
    idempotency_key: StageIdempotencyKey,
    fencing_token: boundary_wrappers::idempotency_primitives::FencingToken,
    alert_fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
    diag: crate::declaration::EscalationDiagnosticContext,
    recorded_at_unix_millis: u64,
) -> OperatorEscalationReceiptView {
    OperatorEscalationReceiptView {
        idempotency_key,
        fencing_token,
        alert_fingerprint,
        failed_capability: diag.failed_capability,
        degraded_dependency: diag.degraded_dependency,
        compatibility_status: diag.compatibility_status,
        durable_job_state: diag.durable_job_state,
        recovery_action: diag.recovery_action,
        record_disposition: EscalationRecordDisposition::NewlyRecorded,
        recorded_at_unix_millis,
    }
}

struct RecordedSinkEntry {
    fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
    view: OperatorEscalationReceiptView,
}

struct ProbeSinkState {
    clock_unix_millis: u64,
    records: BTreeMap<StageIdempotencyKey, RecordedSinkEntry>,
    live_leases: BTreeSet<StageIdempotencyKey>,
    settled_failures: BTreeMap<StageIdempotencyKey, ObservedSettlementOutcome>,
}

impl Default for ProbeSinkState {
    fn default() -> Self {
        Self {
            clock_unix_millis: PROBE_CLOCK_UNIX_MILLIS,
            records: BTreeMap::new(),
            live_leases: BTreeSet::new(),
            settled_failures: BTreeMap::new(),
        }
    }
}

impl ProbeSinkState {
    fn blocking_state_error(
        &self,
        idempotency_key: StageIdempotencyKey,
        check_live_lease: bool,
        escalated_capability: Option<EscalatedCapabilityKind>,
    ) -> Option<OperatorEscalationError> {
        if check_live_lease && self.live_leases.contains(&idempotency_key) {
            return Some(probe_error(
                OperatorEscalationTypedFailure::LiveLeaseConflict {
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                },
                DegradedDependencyKind::DurableStore,
                idempotency_key,
                escalated_capability,
            ));
        }
        self.settled_failures.get(&idempotency_key).map(|outcome| {
            probe_error(
                OperatorEscalationTypedFailure::ReplayedFailure {
                    disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                    outcome: outcome.clone(),
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                },
                DegradedDependencyKind::DurableStore,
                idempotency_key,
                escalated_capability,
            )
        })
    }
}

#[derive(Default)]
pub(super) struct ProbeEscalationSink {
    state: Mutex<ProbeSinkState>,
}

impl ProbeEscalationSink {
    pub(super) fn insert_live_lease(&self, key: StageIdempotencyKey) {
        self.state
            .lock()
            .expect("probe sink mutex is unpoisoned")
            .live_leases
            .insert(key);
    }

    pub(super) fn insert_settled_failure(
        &self,
        key: StageIdempotencyKey,
        outcome: ObservedSettlementOutcome,
    ) {
        self.state
            .lock()
            .expect("probe sink mutex is unpoisoned")
            .settled_failures
            .insert(key, outcome);
    }
}

impl IOperatorEscalationPort for ProbeEscalationSink {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        Box::pin(async move {
            let expected_alert_form = params.plan_params.expected_alert_form();
            let expected_receipt_form = params.plan_params.expected_receipt_form();
            match payload.envelope {
                OperatorEscalationInvocationEnvelope::Fresh(input) => {
                    let diag = decode_probe_alert(
                        &input.incident_alert,
                        expected_alert_form,
                        payload.idempotency_key,
                    )
                    .map_err(|err| *err)?;
                    let view_to_encode = {
                        let mut guard = self.state.lock().expect("probe sink mutex is unpoisoned");
                        if let Some(err) = guard.blocking_state_error(
                            payload.idempotency_key,
                            true,
                            Some(diag.failed_capability),
                        ) {
                            return Err(err);
                        }
                        if let Some(existing) = guard.records.get(&payload.idempotency_key) {
                            if existing.fingerprint != diag.input_fingerprint {
                                return Err(key_payload_mismatch(
                                    payload.idempotency_key,
                                    diag.failed_capability,
                                ));
                            }
                            let mut replay_view = existing.view;
                            replay_view.record_disposition =
                                EscalationRecordDisposition::DeduplicatedReplay;
                            replay_view
                        } else {
                            let fresh_view = fresh_receipt_view(
                                payload.idempotency_key,
                                diag.fencing_token,
                                diag.input_fingerprint,
                                diag,
                                guard.clock_unix_millis,
                            );
                            guard.records.insert(
                                payload.idempotency_key,
                                RecordedSinkEntry {
                                    fingerprint: diag.input_fingerprint,
                                    view: fresh_view,
                                },
                            );
                            fresh_view
                        }
                    };
                    Ok(OperatorEscalationOutput {
                        acknowledgement_receipt: encode_probe_receipt(
                            expected_receipt_form,
                            view_to_encode,
                        ),
                    })
                }
                OperatorEscalationInvocationEnvelope::ResumeByKey => {
                    let replay_view = {
                        let guard = self.state.lock().expect("probe sink mutex is unpoisoned");
                        if let Some(err) =
                            guard.blocking_state_error(payload.idempotency_key, true, None)
                        {
                            return Err(err);
                        }
                        guard.records.get(&payload.idempotency_key).map(|entry| {
                            let mut view = entry.view;
                            view.record_disposition =
                                EscalationRecordDisposition::DeduplicatedReplay;
                            view
                        })
                    };
                    match replay_view {
                        Some(view) => Ok(OperatorEscalationOutput {
                            acknowledgement_receipt: encode_probe_receipt(
                                expected_receipt_form,
                                view,
                            ),
                        }),
                        None => Err(probe_error(
                            OperatorEscalationTypedFailure::LiveLeaseConflict {
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            DegradedDependencyKind::DurableStore,
                            payload.idempotency_key,
                            None,
                        )),
                    }
                }
            }
        })
    }

    fn reconcile_incident<'a>(
        &'a self,
        params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        Box::pin(async move {
            let expected_alert_form = params.plan_params.expected_alert_form();
            let expected_receipt_form = params.plan_params.expected_receipt_form();
            let (existing_view, clock_unix_millis) = {
                let guard = self.state.lock().expect("probe sink mutex is unpoisoned");
                if let Some(err) = guard.blocking_state_error(payload.idempotency_key, false, None)
                {
                    return Err(err);
                }
                let existing = guard.records.get(&payload.idempotency_key).map(|entry| {
                    (entry.fingerprint, {
                        let mut view = entry.view;
                        view.record_disposition = EscalationRecordDisposition::DeduplicatedReplay;
                        view
                    })
                });
                (existing, guard.clock_unix_millis)
            };
            if let Some((stored_fp, view)) = existing_view {
                if stored_fp != payload.expected_alert_fingerprint {
                    return Err(key_payload_mismatch(
                        payload.idempotency_key,
                        view.failed_capability,
                    ));
                }
                return Ok(ReconcileIncidentOutput {
                    recorded_receipt: Some(encode_probe_receipt(expected_receipt_form, view)),
                });
            }
            let Some(alert) = payload.retry_alert else {
                return Ok(ReconcileIncidentOutput {
                    recorded_receipt: None,
                });
            };
            let diag = decode_probe_alert(&alert, expected_alert_form, payload.idempotency_key)
                .map_err(|err| *err)?;
            if diag.input_fingerprint != payload.expected_alert_fingerprint {
                return Err(key_payload_mismatch(
                    payload.idempotency_key,
                    diag.failed_capability,
                ));
            }
            let fresh_view = fresh_receipt_view(
                payload.idempotency_key,
                payload.fencing_token,
                payload.expected_alert_fingerprint,
                diag,
                clock_unix_millis,
            );
            {
                let mut guard = self.state.lock().expect("probe sink mutex is unpoisoned");
                guard.records.insert(
                    payload.idempotency_key,
                    RecordedSinkEntry {
                        fingerprint: payload.expected_alert_fingerprint,
                        view: fresh_view,
                    },
                );
            }
            Ok(ReconcileIncidentOutput {
                recorded_receipt: Some(encode_probe_receipt(expected_receipt_form, fresh_view)),
            })
        })
    }
}

/// Covers: XA-04@v2, RO-05@v2
/// Contract: Box<dyn IOperatorEscalationPort> transfers across threads as Send + Sync and dispatches Fresh recording, ResumeByKey deduplicated replay, absent read-only reconcile lookup (None), and fenced retry completion (Some).
/// Arrange: Box<dyn IOperatorEscalationPort> over ProbeEscalationSink, default HostOnly UnresolvableLease params, a Fresh payload, a ResumeByKey payload on the first key, and a second key ([0x77; 32]) with read-only lookup and token-3 retry payloads.
/// Act: move the boxed trait object onto a spawned OS thread, run escalate_incident (Fresh then ResumeByKey) and reconcile_incident (None lookup, Some token-3 retry, then None lookup), and decode each returned receipt via decode_receipt.
/// Assert: Fresh escalation decodes to NewlyRecorded, ResumeByKey decodes to DeduplicatedReplay, initial lookup returns None, token-3 retry decodes to NewlyRecorded with sequence 3, and post-retry lookup decodes to DeduplicatedReplay with sequence 3.
#[test]
fn dyn_operator_escalation_port_dispatches_fresh_resume_and_reconcile_across_send_sync_futures() {
    // Arrange
    let boxed_port: Box<dyn IOperatorEscalationPort> = Box::new(ProbeEscalationSink::default());
    let escalate_params =
        build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let reconcile_params =
        build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let fresh_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides::default());
    let resume_payload = build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
        idempotency_key: Some(fresh_payload.idempotency_key),
        envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
    });
    let second_key = key_with_correlation(0x77_u8);
    let lookup_before = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
        idempotency_key: Some(second_key),
        retry_alert: Some(None),
        ..ReconcileIncidentPayloadOverrides::default()
    });
    let fenced_retry = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
        idempotency_key: Some(second_key),
        fencing_token: Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(3) },
        )),
        ..ReconcileIncidentPayloadOverrides::default()
    });
    let lookup_after = build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
        idempotency_key: Some(second_key),
        retry_alert: Some(None),
        ..ReconcileIncidentPayloadOverrides::default()
    });

    // Act
    let (fresh_out, resume_out, before_out, retry_out, after_out) = std::thread::spawn(move || {
        let port_ref: &dyn IOperatorEscalationPort = boxed_port.as_ref();
        let first = poll_ready(port_ref.escalate_incident(escalate_params, fresh_payload))
            .expect("fresh escalation succeeds");
        let second = poll_ready(port_ref.escalate_incident(escalate_params, resume_payload))
            .expect("resume-by-key replay succeeds");
        let before = poll_ready(port_ref.reconcile_incident(reconcile_params, lookup_before))
            .expect("absent lookup succeeds");
        let retried = poll_ready(port_ref.reconcile_incident(reconcile_params, fenced_retry))
            .expect("fenced retry succeeds");
        let after = poll_ready(port_ref.reconcile_incident(reconcile_params, lookup_after))
            .expect("post-retry lookup succeeds");
        (first, second, before, retried, after)
    })
    .join()
    .expect("worker thread completes without panic");
    let expected_receipt_form = escalate_params.plan_params.expected_receipt_form();
    let receipt_params = build_operator_escalation_receipt_product_receipt_params(
        OperatorEscalationReceiptProductReceiptParamsOverrides {
            accepted_form: Some(expected_receipt_form),
        },
    );
    let fresh_view = fresh_out
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("fresh receipt decodes under expected_receipt_form");
    let resume_view = resume_out
        .acknowledgement_receipt
        .decode_receipt(receipt_params)
        .expect("replayed receipt decodes under expected_receipt_form");
    let retry_view = retry_out
        .recorded_receipt
        .expect("fenced retry records receipt")
        .decode_receipt(receipt_params)
        .expect("retried receipt decodes under expected_receipt_form");
    let after_view = after_out
        .recorded_receipt
        .expect("post-retry lookup returns recorded receipt")
        .decode_receipt(receipt_params)
        .expect("post-retry receipt decodes under expected_receipt_form");

    // Assert
    assert_eq!(
        fresh_view.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
    assert_eq!(
        resume_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(
        before_out,
        ReconcileIncidentOutput {
            recorded_receipt: None
        }
    );
    assert_eq!(
        retry_view.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
    assert_eq!(retry_view.fencing_token.sequence(), 3);
    assert_eq!(
        after_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay
    );
    assert_eq!(after_view.fencing_token.sequence(), 3);
} // dyn_operator_escalation_port_dispatches_fresh_resume_and_reconcile_across_send_sync_futures
