//! Unit tests proving [`super::IOperatorEscalationPort`] `dyn` `Send + Sync` dispatch across fresh escalation, key-only resumption, and lease-fenced reconciliation alongside whole-error and opaque-source fidelity (`XA-04`, `RO-05`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};

use crate::declaration::{
    CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParamsOverrides, OperatorEscalationReceiptView,
    OperatorRecoveryAction, build_operator_escalation_receipt_product_receipt_params,
    build_raw_operator_escalation_alert_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};

use super::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentParamsOverrides,
    EscalateIncidentPayload, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInputOverrides, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutput, ReconcileIncidentFuture, ReconcileIncidentOutput,
    ReconcileIncidentParams, ReconcileIncidentParamsOverrides, ReconcileIncidentPayload,
    ReconcileIncidentPayloadOverrides, build_escalate_incident_params,
    build_escalate_incident_payload, build_operator_escalation_input,
    build_reconcile_incident_params, build_reconcile_incident_payload,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let ready = match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready.expect("in-memory probe future resolves synchronously")
}

struct RecordedSinkEntry {
    fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
    view: OperatorEscalationReceiptView,
}

#[derive(Default)]
struct ProbeEscalationSink {
    records: Mutex<BTreeMap<StageIdempotencyKey, RecordedSinkEntry>>,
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
                    let received_form = input.incident_alert.form_descriptor();
                    if received_form != expected_alert_form {
                        return Err(OperatorEscalationError::new(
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
                    }
                    let decoded = input
                        .incident_alert
                        .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                            accepted_form: expected_alert_form,
                        })
                        .map_err(|err| {
                            OperatorEscalationError::new(OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::MemberSource {
                                    disposition: OperatorEscalationDisposition::ValueRefusal,
                                    source: Box::new(err),
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            })
                        })?;
                    let diag = *decoded.diagnostic();
                    let view_to_encode = {
                        let mut guard =
                            self.records.lock().expect("probe sink mutex is unpoisoned");
                        if let Some(existing) = guard.get(&payload.idempotency_key) {
                            if existing.fingerprint != diag.input_fingerprint {
                                return Err(OperatorEscalationError::new(
                                    OperatorEscalationErrorParams {
                                        failure:
                                            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                                                member_identifier: Some(
                                                    OperatorEscalationIdentifier::Ipc,
                                                ),
                                            },
                                        degraded_dependency: DegradedDependencyKind::DurableStore,
                                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                        idempotency_key: Some(payload.idempotency_key),
                                        escalated_capability: Some(diag.failed_capability),
                                    },
                                ));
                            }
                            let mut replay_view = existing.view;
                            replay_view.record_disposition =
                                EscalationRecordDisposition::DeduplicatedReplay;
                            replay_view
                        } else {
                            let fresh_view = OperatorEscalationReceiptView {
                                idempotency_key: payload.idempotency_key,
                                fencing_token: diag.fencing_token,
                                alert_fingerprint: diag.input_fingerprint,
                                failed_capability: diag.failed_capability,
                                degraded_dependency: diag.degraded_dependency,
                                compatibility_status: diag.compatibility_status,
                                durable_job_state: diag.durable_job_state,
                                recovery_action: diag.recovery_action,
                                record_disposition: EscalationRecordDisposition::NewlyRecorded,
                                recorded_at_unix_millis: diag.escalated_at_unix_millis,
                            };
                            guard.insert(
                                payload.idempotency_key,
                                RecordedSinkEntry {
                                    fingerprint: diag.input_fingerprint,
                                    view: fresh_view,
                                },
                            );
                            fresh_view
                        }
                    };
                    let receipt = OperatorEscalationReceiptProduct::try_new(
                        OperatorEscalationReceiptProductConstructorParams {
                            form_descriptor: expected_receipt_form,
                            view: view_to_encode,
                        },
                    )
                    .expect("probe receipt view satisfies expected_receipt_form invariants");
                    Ok(OperatorEscalationOutput {
                        acknowledgement_receipt: receipt,
                    })
                }
                OperatorEscalationInvocationEnvelope::ResumeByKey => {
                    let replay_view = {
                        let guard = self.records.lock().expect("probe sink mutex is unpoisoned");
                        guard.get(&payload.idempotency_key).map(|entry| {
                            let mut view = entry.view;
                            view.record_disposition =
                                EscalationRecordDisposition::DeduplicatedReplay;
                            view
                        })
                    };
                    match replay_view {
                        Some(view) => {
                            let receipt = OperatorEscalationReceiptProduct::try_new(
                                OperatorEscalationReceiptProductConstructorParams {
                                    form_descriptor: expected_receipt_form,
                                    view,
                                },
                            )
                            .expect("replayed probe receipt view satisfies form invariants");
                            Ok(OperatorEscalationOutput {
                                acknowledgement_receipt: receipt,
                            })
                        }
                        None => Err(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::DurableStore,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            },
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
            let existing_view = {
                let guard = self.records.lock().expect("probe sink mutex is unpoisoned");
                guard.get(&payload.idempotency_key).map(|entry| {
                    (entry.fingerprint, {
                        let mut view = entry.view;
                        view.record_disposition = EscalationRecordDisposition::DeduplicatedReplay;
                        view
                    })
                })
            };
            if let Some((stored_fp, view)) = existing_view {
                if stored_fp != payload.expected_alert_fingerprint {
                    return Err(OperatorEscalationError::new(
                        OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            degraded_dependency: DegradedDependencyKind::DurableStore,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(payload.idempotency_key),
                            escalated_capability: Some(view.failed_capability),
                        },
                    ));
                }
                let receipt = OperatorEscalationReceiptProduct::try_new(
                    OperatorEscalationReceiptProductConstructorParams {
                        form_descriptor: expected_receipt_form,
                        view,
                    },
                )
                .expect("existing probe receipt view satisfies expected_receipt_form invariants");
                return Ok(ReconcileIncidentOutput {
                    recorded_receipt: Some(receipt),
                });
            }
            let Some(alert) = payload.retry_alert else {
                return Ok(ReconcileIncidentOutput {
                    recorded_receipt: None,
                });
            };
            let received_form = alert.form_descriptor();
            if received_form != expected_alert_form {
                return Err(OperatorEscalationError::new(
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
            }
            let decoded = alert
                .decode_receipt(OperatorEscalationAlertProductReceiptParams {
                    accepted_form: expected_alert_form,
                })
                .map_err(|err| {
                    OperatorEscalationError::new(OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::MemberSource {
                            disposition: OperatorEscalationDisposition::ValueRefusal,
                            source: Box::new(err),
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(payload.idempotency_key),
                        escalated_capability: None,
                    })
                })?;
            let diag = *decoded.diagnostic();
            if diag.input_fingerprint != payload.expected_alert_fingerprint {
                return Err(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(payload.idempotency_key),
                        escalated_capability: Some(diag.failed_capability),
                    },
                ));
            }
            let fresh_view = OperatorEscalationReceiptView {
                idempotency_key: payload.idempotency_key,
                fencing_token: payload.fencing_token,
                alert_fingerprint: payload.expected_alert_fingerprint,
                failed_capability: diag.failed_capability,
                degraded_dependency: diag.degraded_dependency,
                compatibility_status: diag.compatibility_status,
                durable_job_state: diag.durable_job_state,
                recovery_action: diag.recovery_action,
                record_disposition: EscalationRecordDisposition::NewlyRecorded,
                recorded_at_unix_millis: diag.escalated_at_unix_millis,
            };
            {
                let mut guard = self.records.lock().expect("probe sink mutex is unpoisoned");
                guard.insert(
                    payload.idempotency_key,
                    RecordedSinkEntry {
                        fingerprint: payload.expected_alert_fingerprint,
                        view: fresh_view,
                    },
                );
            }
            let receipt = OperatorEscalationReceiptProduct::try_new(
                OperatorEscalationReceiptProductConstructorParams {
                    form_descriptor: expected_receipt_form,
                    view: fresh_view,
                },
            )
            .expect("reconciled probe receipt view satisfies expected_receipt_form invariants");
            Ok(ReconcileIncidentOutput {
                recorded_receipt: Some(receipt),
            })
        })
    }
}

/// Covers: XA-04, RO-05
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
    let second_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x77_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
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

/// Covers: XA-04, RO-05
/// Contract: dyn IOperatorEscalationPort surfaces pre-decode ReceiptFormRefusal ahead of payload decoding, preserves decode_receipt failures intact as downcastable OperatorEscalationDeclarationError member sources, and refuses key reuse under a divergent InputFingerprint with KeyPayloadMismatch.
/// Arrange: &dyn IOperatorEscalationPort over ProbeEscalationSink, default HostOnly UnresolvableLease params, a mismatched-form raw empty alert, a matching-form raw empty alert, and a recorded key replayed under a divergent [0xAB; 64] fingerprint.
/// Act: invoke escalate_incident on the mismatched-form raw empty alert, invoke reconcile_incident with retry_alert carrying the matching-form raw empty alert, and invoke reconcile_incident on a recorded key with the divergent fingerprint.
/// Assert: mismatched form returns whole-equal ReceiptFormRefusal without reading empty bytes, malformed encoding returns whole-equal ValueRefusal MemberSource whose downcast_member_source_ref recovers &EmptyProductEncoding, and divergent fingerprint returns whole-equal KeyPayloadMismatch.
#[test]
fn dyn_operator_escalation_port_surfaces_whole_outer_errors_and_recoverable_opaque_member_sources()
{
    // Arrange
    let sink = ProbeEscalationSink::default();
    let port: &dyn IOperatorEscalationPort = &sink;
    let escalate_params =
        build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let reconcile_params =
        build_reconcile_incident_params(ReconcileIncidentParamsOverrides::default());
    let mismatched_empty_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
            envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                build_operator_escalation_input(OperatorEscalationInputOverrides {
                    incident_alert: Some(build_raw_operator_escalation_alert_product(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                        Vec::new(),
                    )),
                }),
            )),
            ..EscalateIncidentPayloadOverrides::default()
        });
    let malformed_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            retry_alert: Some(Some(build_raw_operator_escalation_alert_product(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                Vec::new(),
            ))),
            ..ReconcileIncidentPayloadOverrides::default()
        });
    let valid_fresh_payload =
        build_escalate_incident_payload(EscalateIncidentPayloadOverrides::default());
    let recorded_key = valid_fresh_payload.idempotency_key;
    let divergent_reconcile_payload =
        build_reconcile_incident_payload(ReconcileIncidentPayloadOverrides {
            idempotency_key: Some(recorded_key),
            expected_alert_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xAB_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
            retry_alert: Some(None),
            ..ReconcileIncidentPayloadOverrides::default()
        });

    // Act
    let form_refusal =
        poll_ready(port.escalate_incident(escalate_params, mismatched_empty_payload))
            .expect_err("mismatched alert form must refuse before decode");
    let decode_failure =
        poll_ready(port.reconcile_incident(reconcile_params, malformed_reconcile_payload))
            .expect_err("empty canonical alert frame must fail decode_receipt");
    let _recorded = poll_ready(port.escalate_incident(escalate_params, valid_fresh_payload))
        .expect("initial valid alert records cleanly");
    let key_mismatch =
        poll_ready(port.reconcile_incident(reconcile_params, divergent_reconcile_payload))
            .expect_err("divergent expected_alert_fingerprint must refuse with KeyPayloadMismatch");

    // Assert
    let expected_form_refusal = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(recorded_key),
        escalated_capability: None,
    });
    let expected_decode_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::ValueRefusal,
            source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(recorded_key),
        escalated_capability: None,
    });
    let expected_key_mismatch = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::DurableStore,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(recorded_key),
        escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
    });
    assert_eq!(form_refusal, expected_form_refusal);
    assert_eq!(decode_failure, expected_decode_outer);
    assert_eq!(
        decode_failure.downcast_member_source_ref::<OperatorEscalationDeclarationError>(),
        Some(&OperatorEscalationDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(key_mismatch, expected_key_mismatch);
} // dyn_operator_escalation_port_surfaces_whole_outer_errors_and_recoverable_opaque_member_sources
