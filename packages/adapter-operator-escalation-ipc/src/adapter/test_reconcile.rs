//! Unit and telemetry-capture tests covering every branch of [`super::IpcOperatorEscalationAdapter`] `reconcile_incident` (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port_substitute::{
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
    SetSubstituteServiceStateParams,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationRecordDisposition, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationDeclarationError, OperatorEscalationEncodingVersion,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProductReceiptParams,
    build_raw_operator_escalation_alert_product,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    IOperatorEscalationPort, ReconcileIncidentOutput, ReconcileIncidentParams,
    ReconcileIncidentPayload,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

use crate::error::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcTransportFailureKind, IpcTransportPhase,
};
use crate::settings::MIN_ESCALATION_CALL_DEADLINE_MILLIS;

use super::interface::{IPC_RECONCILE_SPAN_NAME, IpcOperatorEscalationAdapter};
use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    TEST_INITIAL_UNIX_MILLIS, arm_adapter_telemetry, assert_member_cause_error,
    assert_refusal_escalation_error, build_wired_fixture, compute_fingerprint,
    host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, make_token, run_async,
    run_async_paused,
};

fn invoke_reconcile(
    adapter: &IpcOperatorEscalationAdapter,
    params: ReconcileIncidentParams,
    idempotency_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    expected_alert_fingerprint: InputFingerprint,
    retry_alert: Option<OperatorEscalationAlertProduct>,
) -> Result<ReconcileIncidentOutput, Box<OperatorEscalationError>> {
    run_async(adapter.reconcile_incident(
        params,
        ReconcileIncidentPayload {
            idempotency_key,
            fencing_token,
            expected_alert_fingerprint,
            retry_alert,
        },
    ))
    .map_err(Box::new)
}

/// Covers: XA-04@v5, RO-05@v3, BRANCH-RECONCILE-SLOT-FORM-REFUSED@v2, BRANCH-RECONCILE-RETRY-ALERT-DECODE-SCOPE-OR-FRAME-REFUSED
/// Contract: reconcile_incident refuses plan-disagreeing retry alerts ahead of clock/IPC I/O, refuses oversized/corrupt retry alerts (emitting "max_operator_escalation_alert_encoded_bytes"), and refuses incompatible idempotency scopes for the incident kind.
/// Arrange: wired fixture, mismatched compensation alert, oversized raw alert, and SagaCompensation key paired with HostProcessUnresolvableLease retry alert.
/// Act: arm telemetry capture and invoke reconcile_incident across all three invalid intake cases.
/// Assert: every case matches its whole expected outer OperatorEscalationError and downcast IpcOperatorEscalationError inside IPC_RECONCILE_SPAN_NAME, and oversized alert emits "max_operator_escalation_alert_encoded_bytes".
#[test]
fn reconcile_refuses_slot_form_oversized_alert_and_incompatible_scope() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 80_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let fp = compute_fingerprint(&alert, &fixture.digest_witness);
    let token = make_token(1_u64);
    let params = ReconcileIncidentParams {
        plan_params: host_unresolvable_plan(),
    };

    // Act
    let guard = arm_adapter_telemetry();
    let form_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        token,
        fp,
        Some(build_raw_operator_escalation_alert_product(
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            vec![OperatorEscalationEncodingVersion::V1.wire_code()],
        )),
    )
    .expect_err("mismatched retry alert form must refuse");

    let oversized_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        token,
        fp,
        Some(build_raw_operator_escalation_alert_product(
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            vec![
                OperatorEscalationEncodingVersion::V1.wire_code();
                MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1
            ],
        )),
    )
    .expect_err("oversized retry alert must refuse");

    let wrong_scope_key = make_stage_key(IdempotencyScopeKind::SagaCompensation, 81_u8);
    let scope_err = invoke_reconcile(
        &fixture.adapter,
        params,
        wrong_scope_key,
        token,
        fp,
        Some(alert),
    )
    .expect_err("incompatible idempotency scope must refuse");
    let captured = guard.finish();

    // Assert
    assert_refusal_escalation_error(
        &form_err,
        OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(key),
        None,
    );
    assert_member_cause_error(
        &oversized_err,
        Some(key),
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::PreDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                    actual_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1,
                    max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
                },
            ),
        },
        None,
        None,
    );
    assert_member_cause_error(
        &scope_err,
        Some(wrong_scope_key),
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::PreDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                    incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                    scope_kind: IdempotencyScopeKind::SagaCompensation,
                },
            ),
        },
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == IPC_RECONCILE_SPAN_NAME)
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("outcome") == Some("error")
            && e.field("duration_millis").is_none()
    }));
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("setting") == Some("max_operator_escalation_alert_encoded_bytes")
    }));
} // reconcile_refuses_slot_form_oversized_alert_and_incompatible_scope

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, XA-10@v3, BRANCH-RECONCILE-CLOCK-ERROR@v2, BRANCH-RECONCILE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2, BRANCH-RECONCILE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v2
/// Contract: reconcile_incident preserves pre-dispatch clock errors, confines connect failures as PreEffectFailure, and maps in-flight disconnects and call deadlines as AmbiguousInFlightFailure emitting "call_deadline_millis".
/// Arrange: wired fixtures with faulted clock, paused sink, mid-exchange drop, and paused-clock timeout.
/// Act: invoke reconcile_incident across all four failure conditions while capturing telemetry.
/// Assert: every case matches its whole expected outer OperatorEscalationError and downcast IpcOperatorEscalationError (plus nested ClockSubstituteError::InjectedFaultTriggered), and deadline emits "call_deadline_millis".
#[test]
fn reconcile_handles_clock_connect_in_flight_transport_and_deadline_errors() {
    // Arrange
    let clock_fixture = build_wired_fixture(None, None, 0_u64);
    let _ = clock_fixture
        .clock
        .set_service_state(SetSubstituteServiceStateParams {
            service_state: ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            ),
        });
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 82_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let fp = compute_fingerprint(&alert, &clock_fixture.digest_witness);
    let params = ReconcileIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let probe_payload = ReconcileIncidentPayload {
        idempotency_key: key,
        fencing_token: make_token(1_u64),
        expected_alert_fingerprint: fp,
        retry_alert: None,
    };

    // Act & Assert (clock error)
    let clock_err = run_async(
        clock_fixture
            .adapter
            .reconcile_incident(params, probe_payload.clone()),
    )
    .expect_err("clock failure must fail");
    let expected_clock_cause = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::WallClockSample,
    };
    assert_member_cause_error(
        &clock_err,
        Some(key),
        IpcOperatorEscalationErrorCause::Clock {
            phase: IpcEscalationCallPhase::PreDispatch,
            operation: IpcEscalationClockOperation::WallClock,
            source: Box::new(ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_clock_cause),
            })),
        },
        None,
        None,
    );
    assert_eq!(
        clock_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::clock_error)
            .and_then(ClockError::downcast_member_source::<ClockSubstituteError>),
        Some(&expected_clock_cause),
    );

    // Act & Assert (connect failure)
    let conn_fixture = build_wired_fixture(None, None, 0_u64);
    let _ = conn_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect);
    let conn_err = run_async(
        conn_fixture
            .adapter
            .reconcile_incident(params, probe_payload.clone()),
    )
    .expect_err("paused sink must fail connect");
    assert_member_cause_error(
        &conn_err,
        Some(key),
        IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ConnectBeforeTransmit,
            failure_kind: IpcTransportFailureKind::EndpointMissing,
        },
        None,
        None,
    );

    // Act & Assert (active frame disconnect)
    let drop_fixture = build_wired_fixture(None, None, 0_u64);
    drop_fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::DropBeforeReply));
    let drop_err = run_async(
        drop_fixture
            .adapter
            .reconcile_incident(params, probe_payload.clone()),
    )
    .expect_err("mid-exchange disconnect must fail");
    let observed_drop_kind = match drop_err
        .downcast_member_source_ref::<IpcOperatorEscalationError>()
        .map(IpcOperatorEscalationError::cause)
    {
        Some(IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ActiveFrameExchange,
            failure_kind:
                kind @ (IpcTransportFailureKind::TruncatedStream
                | IpcTransportFailureKind::PeerDisconnected),
        }) => *kind,
        other => panic!("expected ActiveFrameExchange disconnect, got {other:?}"),
    };
    assert_member_cause_error(
        &drop_err,
        Some(key),
        IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ActiveFrameExchange,
            failure_kind: observed_drop_kind,
        },
        None,
        None,
    );

    // Act & Assert (in-flight deadline)
    let timeout_fixture =
        build_wired_fixture(Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS), None, 0_u64);
    timeout_fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::HoldOpenUntilClientCloses));
    let guard = arm_adapter_telemetry();
    let timeout_err = run_async_paused(
        timeout_fixture
            .adapter
            .reconcile_incident(params, probe_payload),
    )
    .expect_err("slow sink must trip deadline");
    let captured = guard.finish();
    assert_member_cause_error(
        &timeout_err,
        Some(key),
        IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            deadline_millis: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
        },
        None,
        None,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("call_deadline_millis")
    }));
} // reconcile_handles_clock_connect_in_flight_transport_and_deadline_errors

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-RECONCILE-ABSENT-PROBE-NONE@v2, BRANCH-RECONCILE-RECEIPT-RETURNED-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2, BRANCH-RECONCILE-SUPERSEDED-TOKEN-POLICY-OR-KEY-PAYLOAD-MISMATCH, BRANCH-RECONCILE-OBSERVED-OR-REPLAYED-REJECTION
/// Contract: reconcile_incident returns None on absent probe, NewlyRecorded on fenced retry delivery, DeduplicatedReplay on subsequent probe, NotificationDeliveryFailed on post-settlement notification failure, SupersededReconcileToken on stale token, SinkPolicyRejected / KeyPayloadMismatch on policy or fingerprint conflicts, and ObservedRejectionSettled / ReplayedFailure on counterparty rejections.
/// Arrange: wired fixture with healthy, PostSettlementNotificationFailed, SinkPolicyValueRejected, and ObservedServiceRejectionSettled sink states.
/// Act: execute probe -> fenced retry -> probe replay -> stale token -> fingerprint mismatch -> policy rejection -> notification failure -> observed and replayed rejections.
/// Assert: every success matches its expected receipt disposition and every failure matches its whole expected outer OperatorEscalationError and downcast IpcOperatorEscalationError.
#[test]
fn reconcile_covers_probe_retry_superseded_policy_notification_and_observed_rejections() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 1_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 85_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let fp = compute_fingerprint(&alert, &fixture.digest_witness);
    let other_fp = compute_fingerprint(
        &make_host_unresolvable_alert(key, 2_u32),
        &fixture.digest_witness,
    );
    let params = ReconcileIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let expected_form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;

    // Act & Assert: absent probe -> None
    let absent = invoke_reconcile(&fixture.adapter, params, key, make_token(2_u64), fp, None)
        .expect("absent probe succeeds");
    assert!(absent.recorded_receipt.is_none());

    // Act & Assert: fenced retry -> NewlyRecorded
    let delivered = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        make_token(2_u64),
        fp,
        Some(alert),
    )
    .expect("fenced retry delivers");
    let delivered_view = delivered
        .recorded_receipt
        .expect("receipt present")
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("receipt decodes");
    assert_eq!(
        delivered_view.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
    assert_eq!(delivered_view.fencing_token, make_token(2_u64));

    // Act & Assert: probe replay -> DeduplicatedReplay
    let replayed = invoke_reconcile(&fixture.adapter, params, key, make_token(3_u64), fp, None)
        .expect("probe replay succeeds");
    let replayed_view = replayed
        .recorded_receipt
        .expect("receipt present")
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("replay decodes");
    assert_eq!(
        replayed_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );

    // Act & Assert: superseded token -> PreEffectFailure SupersededReconcileToken
    let stale_err = invoke_reconcile(&fixture.adapter, params, key, make_token(1_u64), fp, None)
        .expect_err("stale token must fail");
    assert_member_cause_error(
        &stale_err,
        Some(key),
        IpcOperatorEscalationErrorCause::SupersededReconcileToken {
            presented_token: make_token(1_u64),
            active_token: make_token(2_u64),
        },
        None,
        None,
    );

    // Act & Assert: key payload mismatch -> ValueRefusal KeyPayload
    let mismatch_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        make_token(3_u64),
        other_fp,
        None,
    )
    .expect_err("mismatched fingerprint must fail");
    assert_refusal_escalation_error(
        &mismatch_err,
        OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(key),
        None,
    );

    // Act & Assert: SinkPolicyRejected -> ValueRefusal
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::SinkPolicyValueRejected);
    let policy_key = make_stage_key(IdempotencyScopeKind::StageExecution, 86_u8);
    let policy_err = invoke_reconcile(
        &fixture.adapter,
        params,
        policy_key,
        make_token(1_u64),
        fp,
        None,
    )
    .expect_err("sink policy rejection must fail");
    assert_member_cause_error(
        &policy_err,
        Some(policy_key),
        IpcOperatorEscalationErrorCause::SinkPolicyRejected,
        None,
        None,
    );

    // Act & Assert: PostSettlementNotificationFailed -> SettledPostEffectFailure
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::PostSettlementNotificationFailed);
    let notif_key = make_stage_key(IdempotencyScopeKind::StageExecution, 87_u8);
    let notif_alert = make_host_unresolvable_alert(notif_key, 1_u32);
    let notif_fp = compute_fingerprint(&notif_alert, &fixture.digest_witness);
    let notif_err = invoke_reconcile(
        &fixture.adapter,
        params,
        notif_key,
        make_token(2_u64),
        notif_fp,
        Some(notif_alert),
    )
    .expect_err("post-settlement notification failure must fail");
    assert_member_cause_error(
        &notif_err,
        Some(notif_key),
        IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );

    // Act & Assert: ObservedRejectionSettled then ReplayedObservedRejection
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::ObservedServiceRejectionSettled);
    let obs_key = make_stage_key(IdempotencyScopeKind::StageExecution, 88_u8);
    let obs_alert = make_host_unresolvable_alert(obs_key, 1_u32);
    let obs_fp = compute_fingerprint(&obs_alert, &fixture.digest_witness);
    let obs_err = invoke_reconcile(
        &fixture.adapter,
        params,
        obs_key,
        make_token(2_u64),
        obs_fp,
        Some(obs_alert),
    )
    .expect_err("observed rejection must return SettledPostEffectFailure");
    assert_member_cause_error(
        &obs_err,
        Some(obs_key),
        IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        },
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );

    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    let replay_obs_err = invoke_reconcile(
        &fixture.adapter,
        params,
        obs_key,
        make_token(3_u64),
        obs_fp,
        None,
    )
    .expect_err("replayed observed rejection must return ReplayedFailure");
    let expected_obs =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: TEST_INITIAL_UNIX_MILLIS + 7_u64,
            observed_fact_bytes: Vec::new(),
        })
        .expect("observed settlement valid");
    let expected_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: make_token(3_u64),
            settled_at_unix_millis: TEST_INITIAL_UNIX_MILLIS + 7_u64,
            observation: expected_obs,
        })
        .expect("observed outcome valid");
    assert_refusal_escalation_error(
        &replay_obs_err,
        OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            outcome: expected_outcome,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(obs_key),
        None,
    );
} // reconcile_covers_probe_retry_superseded_policy_notification_and_observed_rejections
