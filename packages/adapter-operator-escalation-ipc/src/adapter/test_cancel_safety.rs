//! Unit tests verifying future-drop cancel safety across pre-dispatch and in-flight `escalate_incident` and `reconcile_incident` calls with zero real-time waits (`XA-03`, `XA-04`, `RO-05`).

use std::future::Future;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalationRecordDisposition, OperatorEscalationIdentifier,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProductReceiptParams,
};
use operator_escalation_port::error::OperatorEscalationTypedFailure;
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope, ReconcileIncidentParams,
    ReconcileIncidentPayload,
};

use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    assert_refusal_escalation_error, build_wired_fixture, compute_fingerprint,
    host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, make_token, run_async,
};

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-ESCALATE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2, BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v3
/// Contract: dropping an escalate_incident future before store custody cancels cleanly without acquiring a lease or transmitting an IPC frame, and dropping it in flight holds no lock guard across .await and leaves the unsettled store lease to lapse cleanly for key-only ResumeByKey recovery.
/// Arrange: wired fixture for pre-custody drop plus a wired fixture with default call deadline and HoldOpenUntilClientCloses scripted sink fault for in-flight drop.
/// Act: drop an unpolled escalate_incident future then run Fresh on the same key; poll an in-flight Fresh escalate_incident future alongside the sink's HoldOpenUntilClientCloses entry signal and drop it once the sink enters the hold state, clear the fault, probe ResumeByKey before lease expiry, then advance the store virtual clock and recover via ResumeByKey.
/// Assert: pre-custody drop leaves clock invocation_count == 0 and allows immediate Fresh NewlyRecorded; in-flight drop observes the HoldOpenUntilClientCloses entry signal before completion, leaves the pending-alert cache unlocked and populated, surfaces LiveLeaseConflict before lease lapse, and recovers cleanly to NewlyRecorded with cache eviction after lease lapse.
#[test]
fn escalate_incident_drop_cancel_safety_pre_custody_and_in_flight() {
    // Arrange
    let pre_fixture = build_wired_fixture(None, None, 0_u64);
    let pre_key = make_stage_key(IdempotencyScopeKind::StageExecution, 95_u8);
    let pre_alert = make_host_unresolvable_alert(pre_key, 1_u32);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let receipt_params = OperatorEscalationReceiptProductReceiptParams {
        accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
    };

    let in_flight_fixture = build_wired_fixture(None, None, 0_u64);
    in_flight_fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::HoldOpenUntilClientCloses));
    let hold_signal = in_flight_fixture.sink.hold_entered_signal();
    let in_flight_key = make_stage_key(IdempotencyScopeKind::StageExecution, 96_u8);
    let in_flight_alert = make_host_unresolvable_alert(in_flight_key, 1_u32);

    // Act (pre-custody drop-cancel)
    let dropped_pre_fut = pre_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: pre_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: pre_alert.clone(),
            }),
        },
    );
    drop(dropped_pre_fut);
    let pre_clock_invocations_after_drop = pre_fixture.clock.snapshot().invocation_count;
    let pre_cached_after_drop = pre_fixture.adapter.get_pending_alert(pre_key);
    let pre_fresh_out = run_async(pre_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: pre_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: pre_alert,
            }),
        },
    ))
    .expect("fresh escalation succeeds cleanly after pre-custody future drop");

    // Act (in-flight drop-cancel synchronized on HoldOpenUntilClientCloses entry signal)
    let cancelled_in_flight = run_async(async {
        let mut fut = std::pin::pin!(in_flight_fixture.adapter.escalate_incident(
            params,
            EscalateIncidentPayload {
                idempotency_key: in_flight_key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: in_flight_alert,
                }),
            },
        ));
        let mut hold_wait = std::pin::pin!(hold_signal.wait());
        std::future::poll_fn(|cx| {
            if hold_wait.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(true);
            }
            if fut.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(false);
            }
            if hold_wait.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(true);
            }
            std::task::Poll::Pending
        })
        .await
    });
    in_flight_fixture.sink.set_scripted_fault(None);
    let cached_after_in_flight_drop = in_flight_fixture.adapter.get_pending_alert(in_flight_key);
    let conflict_err = run_async(in_flight_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: in_flight_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unsettled lease after in-flight drop must conflict before lapse");

    let lease_ms = in_flight_fixture
        .declaration
        .idempotency_store_selection()
        .timing_policy()
        .lease_duration_millis();
    let _ = in_flight_fixture.store.advance_virtual_clock(
        AdvanceSubstituteClockParams {
            delta_millis: lease_ms,
        },
        AdvanceSubstituteClockPayload,
    );
    let recovered_out = run_async(in_flight_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: in_flight_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("lapsed lease after in-flight drop recovers cleanly via ResumeByKey");
    let cached_after_recovery = in_flight_fixture.adapter.get_pending_alert(in_flight_key);

    // Assert
    assert_eq!(pre_clock_invocations_after_drop, 0_u64);
    assert!(pre_cached_after_drop.is_none());
    assert_eq!(
        pre_fresh_out
            .acknowledgement_receipt
            .decode_receipt(receipt_params)
            .expect("pre receipt decodes")
            .record_disposition,
        EscalationRecordDisposition::NewlyRecorded,
    );
    assert!(cancelled_in_flight);
    assert!(cached_after_in_flight_drop.is_some());
    assert_refusal_escalation_error(
        &conflict_err,
        OperatorEscalationTypedFailure::LiveLeaseConflict {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        Some(in_flight_key),
        None,
    );
    assert_eq!(
        recovered_out
            .acknowledgement_receipt
            .decode_receipt(receipt_params)
            .expect("recovered receipt decodes")
            .record_disposition,
        EscalationRecordDisposition::NewlyRecorded,
    );
    assert!(cached_after_recovery.is_none());
} // escalate_incident_drop_cancel_safety_pre_custody_and_in_flight

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-RECONCILE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2, BRANCH-RECONCILE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v2
/// Contract: dropping a reconcile_incident future before transmit leaves sink state unchanged, and dropping it in flight holds no lock guard across .await so subsequent fenced reconciliation re-probes and retries safely.
/// Arrange: wired fixture for pre-transmit drop plus a wired fixture with default call deadline and HoldOpenUntilClientCloses scripted sink fault for in-flight drop.
/// Act: drop an unpolled reconcile_incident retry future then probe the sink; poll an in-flight reconcile_incident probe alongside the sink's HoldOpenUntilClientCloses entry signal and drop it once the sink enters the hold state, clear the fault, then run a follow-up fenced probe and fenced retry.
/// Assert: pre-transmit drop leaves clock invocation_count == 0 and probe returns None; in-flight drop observes the HoldOpenUntilClientCloses entry signal before completion, follow-up fenced probe returns None, and follow-up fenced retry commits NewlyRecorded.
#[test]
fn reconcile_incident_drop_cancel_safety_pre_transmit_and_in_flight() {
    // Arrange
    let pre_fixture = build_wired_fixture(None, None, 0_u64);
    let pre_key = make_stage_key(IdempotencyScopeKind::StageExecution, 97_u8);
    let pre_alert = make_host_unresolvable_alert(pre_key, 1_u32);
    let pre_fp = compute_fingerprint(&pre_alert, &pre_fixture.digest_witness);
    let params = ReconcileIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let receipt_params = OperatorEscalationReceiptProductReceiptParams {
        accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
    };

    let in_flight_fixture = build_wired_fixture(None, None, 0_u64);
    in_flight_fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::HoldOpenUntilClientCloses));
    let hold_signal = in_flight_fixture.sink.hold_entered_signal();
    let in_flight_key = make_stage_key(IdempotencyScopeKind::StageExecution, 98_u8);
    let in_flight_alert = make_host_unresolvable_alert(in_flight_key, 1_u32);
    let in_flight_fp = compute_fingerprint(&in_flight_alert, &in_flight_fixture.digest_witness);

    // Act (pre-transmit drop-cancel)
    let dropped_pre_fut = pre_fixture.adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key: pre_key,
            fencing_token: make_token(1_u64),
            expected_alert_fingerprint: pre_fp,
            retry_alert: Some(pre_alert),
        },
    );
    drop(dropped_pre_fut);
    let pre_clock_invocations_after_drop = pre_fixture.clock.snapshot().invocation_count;
    let pre_probe_out = run_async(pre_fixture.adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key: pre_key,
            fencing_token: make_token(1_u64),
            expected_alert_fingerprint: pre_fp,
            retry_alert: None,
        },
    ))
    .expect("probe after pre-transmit drop succeeds");

    // Act (in-flight drop-cancel synchronized on HoldOpenUntilClientCloses entry signal)
    let cancelled_in_flight = run_async(async {
        let mut fut = std::pin::pin!(in_flight_fixture.adapter.reconcile_incident(
            params,
            ReconcileIncidentPayload {
                idempotency_key: in_flight_key,
                fencing_token: make_token(1_u64),
                expected_alert_fingerprint: in_flight_fp,
                retry_alert: None,
            },
        ));
        let mut hold_wait = std::pin::pin!(hold_signal.wait());
        std::future::poll_fn(|cx| {
            if hold_wait.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(true);
            }
            if fut.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(false);
            }
            if hold_wait.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(true);
            }
            std::task::Poll::Pending
        })
        .await
    });
    in_flight_fixture.sink.set_scripted_fault(None);
    let follow_probe_out = run_async(in_flight_fixture.adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key: in_flight_key,
            fencing_token: make_token(2_u64),
            expected_alert_fingerprint: in_flight_fp,
            retry_alert: None,
        },
    ))
    .expect("follow-up fenced probe succeeds cleanly after in-flight drop");
    let follow_retry_out = run_async(in_flight_fixture.adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key: in_flight_key,
            fencing_token: make_token(2_u64),
            expected_alert_fingerprint: in_flight_fp,
            retry_alert: Some(in_flight_alert),
        },
    ))
    .expect("follow-up fenced retry commits cleanly after in-flight drop");

    // Assert
    assert_eq!(pre_clock_invocations_after_drop, 0_u64);
    assert!(pre_probe_out.recorded_receipt.is_none());
    assert!(cancelled_in_flight);
    assert!(follow_probe_out.recorded_receipt.is_none());
    assert_eq!(
        follow_retry_out
            .recorded_receipt
            .expect("retry receipt present")
            .decode_receipt(receipt_params)
            .expect("retry receipt decodes")
            .record_disposition,
        EscalationRecordDisposition::NewlyRecorded,
    );
} // reconcile_incident_drop_cancel_safety_pre_transmit_and_in_flight
