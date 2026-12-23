//! Unit and telemetry-capture tests covering every branch of [`super::IpcOperatorEscalationAdapter`] `reconcile_incident` (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, ObservedSettlementFactKind,
    StageIdempotencyKey,
};
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, SetSubstituteServiceStateParams,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationRecordDisposition, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationDeclarationError, OperatorEscalationEncodingVersion,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProductReceiptParams,
    OperatorRecoveryAction, build_raw_operator_escalation_alert_product,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationRefusalDetail, OperatorEscalationRefusalKind, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    IOperatorEscalationPort, ReconcileIncidentOutput, ReconcileIncidentParams,
    ReconcileIncidentPayload,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationError, IpcOperatorEscalationErrorCause,
    IpcOperatorEscalationErrorKind, IpcOperatorEscalationErrorParams, IpcReceiptMismatchKind,
    IpcTransportPhase,
};
use crate::settings::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_RECEIPT_FRAME_BYTES,
};

use super::interface::{IPC_RECONCILE_SPAN_NAME, IpcOperatorEscalationAdapter};
use super::mock_sink::ScriptedSinkFault;
use super::test_harness::{
    arm_adapter_telemetry, build_wired_fixture, compute_fingerprint, host_unresolvable_plan,
    make_host_unresolvable_alert, make_stage_key, make_token, run_async, run_async_paused,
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

fn expect_ambiguous_member_error(err: &OperatorEscalationError) -> &IpcOperatorEscalationError {
    assert_eq!(
        err.disposition(),
        OperatorEscalationDisposition::AmbiguousInFlightFailure,
    );
    err.downcast_member_source_ref::<IpcOperatorEscalationError>()
        .expect("MemberSource must be IpcOperatorEscalationError")
}

fn assert_ambiguous_reconcile_error(
    actual: &OperatorEscalationError,
    idempotency_key: StageIdempotencyKey,
    expected_member: &IpcOperatorEscalationError,
) {
    let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(idempotency_key),
        escalated_capability: expected_member.escalated_capability(),
    });
    assert_eq!(actual, &expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<IpcOperatorEscalationError>(),
        Some(expected_member),
    );
}

/// Covers: XA-04, RO-05, BRANCH-RECONCILE-SLOT-FORM-REFUSED, BRANCH-RECONCILE-RETRY-ALERT-DECODE-SCOPE-OR-FRAME-REFUSED
/// Contract: reconcile_incident refuses plan-disagreeing retry alerts ahead of clock/IPC I/O, refuses oversized/corrupt retry alerts (emitting "max_operator_escalation_alert_encoded_bytes"), and refuses incompatible idempotency scopes for the incident kind.
/// Arrange: wired fixture, mismatched compensation alert, oversized raw alert, and SagaCompensation key paired with HostProcessUnresolvableLease retry alert.
/// Act: arm telemetry capture and invoke reconcile_incident across all three invalid intake cases.
/// Assert: mismatched form returns ReceiptFormRefusal inside IPC_RECONCILE_SPAN_NAME; oversized alert emits setting event and wraps ProductEncodingExceedsMaximum; wrong scope returns IncompatibleIdempotencyScopeForIncident.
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
    assert_eq!(
        form_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        form_err.refusal_detail(),
        Some(&OperatorEscalationRefusalDetail::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
        }),
    );
    assert_eq!(
        oversized_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::declaration_error),
        Some(
            &OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1,
                max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
            }
        ),
    );
    assert!(matches!(
        scope_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::declaration_error),
        Some(OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident { .. })
    ));
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == IPC_RECONCILE_SPAN_NAME)
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("setting") == Some("max_operator_escalation_alert_encoded_bytes")
    }));
} // reconcile_refuses_slot_form_oversized_alert_and_incompatible_scope

/// Covers: XA-03, XA-04, RO-05, BRANCH-RECONCILE-CLOCK-ERROR, BRANCH-RECONCILE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED, BRANCH-RECONCILE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL
/// Contract: reconcile_incident preserves pre-dispatch clock errors, confines connect failures as PreEffectFailure, and maps in-flight disconnects and call deadlines as AmbiguousInFlightFailure emitting "call_deadline_millis".
/// Arrange: wired fixtures with faulted clock, paused sink, mid-exchange drop, and paused-clock timeout.
/// Act: invoke reconcile_incident across all four failure conditions while capturing telemetry.
/// Assert: exact error phases, kinds, preserved ClockError, and "call_deadline_millis" event.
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
    assert_eq!(
        clock_err.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    assert!(
        clock_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::clock_error)
            .is_some()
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
    assert_eq!(
        conn_err.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    assert!(
        matches!(
            conn_err
                .downcast_member_source_ref::<IpcOperatorEscalationError>()
                .map(IpcOperatorEscalationError::cause),
            Some(IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ConnectBeforeTransmit,
                ..
            })
        ),
        "unexpected conn_err: {:?}",
        conn_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::cause),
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
    assert!(matches!(
        expect_ambiguous_member_error(&drop_err).cause(),
        IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ActiveFrameExchange,
            ..
        }
    ));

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
    assert_eq!(
        expect_ambiguous_member_error(&timeout_err).kind(),
        IpcOperatorEscalationErrorKind::CallDeadlineElapsed,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("call_deadline_millis")
    }));
} // reconcile_handles_clock_connect_in_flight_transport_and_deadline_errors

/// Covers: XA-03, XA-04, RO-05, BRANCH-RECONCILE-ABSENT-PROBE-NONE, BRANCH-RECONCILE-RECEIPT-RETURNED-OR-POST-SETTLEMENT-NOTIFICATION-FAILED, BRANCH-RECONCILE-SUPERSEDED-TOKEN-POLICY-OR-KEY-PAYLOAD-MISMATCH, BRANCH-RECONCILE-OBSERVED-OR-REPLAYED-REJECTION
/// Contract: reconcile_incident returns None on absent probe, NewlyRecorded on fenced retry delivery, DeduplicatedReplay on subsequent probe, NotificationDeliveryFailed on post-settlement notification failure, SupersededReconcileToken on stale token, SinkPolicyRejected / KeyPayloadMismatch on policy or fingerprint conflicts, and ObservedRejectionSettled / ReplayedFailure on counterparty rejections.
/// Arrange: wired fixture with healthy, PostSettlementNotificationFailed, SinkPolicyValueRejected, and ObservedServiceRejectionSettled sink states.
/// Act: execute probe -> fenced retry -> probe replay -> stale token -> fingerprint mismatch -> policy rejection -> notification failure -> observed and replayed rejections.
/// Assert: every success and failure outcome matches its documented disposition, error kind, and receipt disposition.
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

    // Act: absent probe -> None
    let absent = invoke_reconcile(&fixture.adapter, params, key, make_token(2_u64), fp, None)
        .expect("absent probe succeeds");
    assert!(absent.recorded_receipt.is_none());

    // Act: fenced retry -> NewlyRecorded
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

    // Act: probe replay -> DeduplicatedReplay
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

    // Act: superseded token -> PreEffectFailure SupersededReconcileToken
    let stale_err = invoke_reconcile(&fixture.adapter, params, key, make_token(1_u64), fp, None)
        .expect_err("stale token must fail");
    assert_eq!(
        stale_err.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    assert_eq!(
        stale_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::cause),
        Some(&IpcOperatorEscalationErrorCause::SupersededReconcileToken {
            presented_token: make_token(1_u64),
            active_token: make_token(2_u64),
        }),
    );

    // Act: key payload mismatch -> ValueRefusal KeyPayload
    let mismatch_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        make_token(3_u64),
        other_fp,
        None,
    )
    .expect_err("mismatched fingerprint must fail");
    assert_eq!(
        mismatch_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::KeyPayload)
    );

    // Act: SinkPolicyRejected -> ValueRefusal
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::SinkPolicyValueRejected);
    let policy_err = invoke_reconcile(
        &fixture.adapter,
        params,
        make_stage_key(IdempotencyScopeKind::StageExecution, 86_u8),
        make_token(1_u64),
        fp,
        None,
    )
    .expect_err("sink policy rejection must fail");
    assert_eq!(
        policy_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        policy_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::kind),
        Some(IpcOperatorEscalationErrorKind::SinkPolicyRejected),
    );

    // Act: PostSettlementNotificationFailed -> SettledPostEffectFailure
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
    assert_eq!(
        notif_err.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure,
    );
    assert_eq!(
        notif_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::kind),
        Some(IpcOperatorEscalationErrorKind::NotificationDeliveryFailed),
    );

    // Act: ObservedRejectionSettled then ReplayedObservedRejection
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
    assert_eq!(
        obs_err.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure,
    );
    assert_eq!(
        obs_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::cause),
        Some(&IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        }),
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
    assert_eq!(
        replay_obs_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal,
    );
    assert_eq!(
        replay_obs_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::ReplayedSettlement),
    );
} // reconcile_covers_probe_retry_superseded_policy_notification_and_observed_rejections

/// Covers: XA-04, RO-05, BRANCH-RECONCILE-RECEIPT-FRAME-TOO-LARGE-OR-CODEC-MISMATCH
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
    let over_err = invoke_reconcile(&fixture.adapter, params, key, make_token(2_u64), fp, None)
        .expect_err("oversized receipt prefix must refuse");
    let captured = guard.finish();
    let expected_over_member = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
        cause: IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
            announced_bytes: ESCALATION_IPC_FRAME_PREFIX_BYTES + 999_999_usize,
            max_frame_bytes: MIN_ESCALATION_RECEIPT_FRAME_BYTES,
        },
        escalated_capability: None,
        durable_job_state: None,
    });
    assert_ambiguous_reconcile_error(&over_err, key, &expected_over_member);
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("max_receipt_frame_bytes")
    }));

    // AbsentOnProbe on retry_alert: Some
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::UnexpectedAbsentOnRetry));
    let absent_retry_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        make_token(2_u64),
        fp,
        Some(alert.clone()),
    )
    .expect_err("AbsentOnProbe on retry must fail");
    let expected_absent_retry_member =
        IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
            cause: IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
            },
            escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
            durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        });
    assert_ambiguous_reconcile_error(&absent_retry_err, key, &expected_absent_retry_member);

    // Invalid SupersededReconcileToken (active <= presented)
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::InvalidSupersededToken {
            active_sequence: 2_u64,
        }));
    let bad_sup_err = invoke_reconcile(&fixture.adapter, params, key, make_token(2_u64), fp, None)
        .expect_err("non-greater superseded token must fail as AmbiguousInFlightFailure");
    let expected_bad_sup_member =
        IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
            cause: IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                expected_form,
            },
            escalated_capability: None,
            durable_job_state: None,
        });
    assert_ambiguous_reconcile_error(&bad_sup_err, key, &expected_bad_sup_member);

    // Unexpected NewlyRecorded on retry_alert: None
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::UnexpectedNewlyRecordedOnProbe));
    let bad_new_err = invoke_reconcile(&fixture.adapter, params, key, make_token(2_u64), fp, None)
        .expect_err("NewlyRecorded on probe must fail");
    let expected_bad_new_member =
        IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
            cause: IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::FencingToken,
                expected_form,
            },
            escalated_capability: Some(EscalatedCapabilityKind::IdempotencyCustody),
            durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        });
    assert_ambiguous_reconcile_error(&bad_new_err, key, &expected_bad_new_member);

    // Mismatched fingerprint on retry
    fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::MismatchedReceiptFingerprint));
    let bad_fp_err = invoke_reconcile(
        &fixture.adapter,
        params,
        key,
        make_token(2_u64),
        fp,
        Some(alert),
    )
    .expect_err("mismatched fingerprint must fail");
    let expected_bad_fp_member =
        IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
            cause: IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind: IpcReceiptMismatchKind::AlertFingerprint,
                expected_form,
            },
            escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
            durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        });
    assert_ambiguous_reconcile_error(&bad_fp_err, key, &expected_bad_fp_member);
} // reconcile_rejects_oversized_receipt_invalid_superseded_and_mismatches
