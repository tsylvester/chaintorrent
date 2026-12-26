//! Unit and telemetry-capture tests covering adversarial sink receipt-frame, superseded-token, and identity-mismatch faults on [`super::IpcOperatorEscalationAdapter`] `reconcile_incident` (`XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use operator_escalation_port::declaration::{
    EscalatedCapabilityKind, EscalatedDurableJobState, OperatorEscalationDeclarationError,
    OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::port::{
    IOperatorEscalationPort, ReconcileIncidentParams, ReconcileIncidentPayload,
};

use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcReceiptMismatchKind,
};
use crate::settings::{ESCALATION_IPC_FRAME_PREFIX_BYTES, MIN_ESCALATION_RECEIPT_FRAME_BYTES};

use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    arm_adapter_telemetry, assert_member_cause_error, build_wired_fixture, compute_fingerprint,
    host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, make_token, run_async,
};

/// Covers: XA-04@v4, RO-05@v2, BRANCH-RECONCILE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH
/// Contract: reconcile_incident rejects oversized inbound receipt prefixes (emitting "max_receipt_frame_bytes"), AbsentOnProbe when retry_alert is Some, invalid SupersededReconcileToken (active <= presented), NewlyRecorded on retry_alert: None, and mismatched receipt fields as AmbiguousInFlightFailure.
/// Arrange: wired fixture with MIN_ESCALATION_RECEIPT_FRAME_BYTES ceiling and scripted sink faults.
/// Act: arm telemetry capture and invoke reconcile_incident across each adversarial sink response.
/// Assert: every case matches the whole expected outer OperatorEscalationError (AmbiguousInFlightFailure, LocalIpcChannel, RunGuidedRepair, Ipc, idempotency_key, escalated_capability) and downcast IpcOperatorEscalationError (exact cause, escalated_capability, durable_job_state), and oversized prefix emits WARN setting "max_receipt_frame_bytes".
#[test]
fn reconcile_rejects_oversized_receipt_invalid_superseded_and_mismatches() {
    // Arrange
    let fixture = build_wired_fixture(None, Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES), 0_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 90_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let fp = compute_fingerprint(&alert, &fixture.digest_witness);
    let params = ReconcileIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let expected_form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;

    // Act & Assert: oversized prefix
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len: 999_999_u32,
        }));
    let guard = arm_adapter_telemetry();
    let over_err = run_async(fixture.adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key: key,
            fencing_token: make_token(2_u64),
            expected_alert_fingerprint: fp,
            retry_alert: None,
        },
    ))
    .expect_err("oversized receipt prefix must refuse");
    let captured = guard.finish();
    assert_member_cause_error(
        &over_err,
        Some(key),
        IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
            announced_bytes: ESCALATION_IPC_FRAME_PREFIX_BYTES + 999_999_usize,
            max_frame_bytes: MIN_ESCALATION_RECEIPT_FRAME_BYTES,
        },
        None,
        None,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("max_receipt_frame_bytes")
    }));

    let scripted_cases = [
        (
            "absent_on_retry",
            ScriptedSinkFault::UnexpectedAbsentOnRetry,
            Some(alert.clone()),
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            Some(EscalatedCapabilityKind::FilesystemCommit),
            Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        ),
        (
            "invalid_superseded_token",
            ScriptedSinkFault::InvalidSupersededToken {
                active_sequence: 2_u64,
            },
            None,
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                expected_form,
            },
            None,
            None,
        ),
        (
            "unexpected_newly_recorded_on_probe",
            ScriptedSinkFault::UnexpectedNewlyRecordedOnProbe,
            None,
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                expected_form,
            },
            Some(EscalatedCapabilityKind::IdempotencyCustody),
            Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        ),
        (
            "mismatched_fingerprint_on_retry",
            ScriptedSinkFault::MismatchedReceiptFingerprint,
            Some(alert),
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::AlertFingerprint,
                expected_form,
            },
            Some(EscalatedCapabilityKind::FilesystemCommit),
            Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        ),
    ];
    for (case_name, fault, retry_alert, expected_cause, expected_cap, expected_job) in
        scripted_cases
    {
        fixture.sink.set_scripted_fault(Some(fault));
        let err = run_async(fixture.adapter.reconcile_incident(
            params,
            ReconcileIncidentPayload {
                idempotency_key: key,
                fencing_token: make_token(2_u64),
                expected_alert_fingerprint: fp,
                retry_alert,
            },
        ))
        .expect_err(case_name);
        assert_member_cause_error(&err, Some(key), expected_cause, expected_cap, expected_job);
    }
} // reconcile_rejects_oversized_receipt_invalid_superseded_and_mismatches
