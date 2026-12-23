//! Unit and telemetry-capture tests covering core intake, store, replay, and commit branches of [`super::IpcOperatorEscalationAdapter`] `escalate_incident` (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, SetSubstituteServiceStateParams,
};
use operator_escalation_port::declaration::{
    EscalationRecordDisposition, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
    OperatorEscalationEncodingVersion, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProductReceiptParams,
    build_raw_operator_escalation_alert_product,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationRefusalDetail, OperatorEscalationRefusalKind,
};
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

use crate::error::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind, IpcTransportPhase,
};
use crate::settings::{
    EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
    IpcOperatorEscalationSettingsOverrides, MIN_ESCALATION_ALERT_FRAME_BYTES,
    build_ipc_operator_escalation_settings,
};

use super::interface::IPC_ESCALATE_SPAN_NAME;
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
};
use super::test_harness::{
    arm_adapter_telemetry, build_wired_fixture, host_unresolvable_plan,
    make_host_unresolvable_alert, make_stage_key, run_async,
};

/// Covers: XA-04, RO-05, BRANCH-ESCALATE-SLOT-FORM-REFUSED
/// Contract: escalate_incident refuses plan-disagreeing alert forms ahead of decoding, clock reads, store custody, or IPC I/O and emits a warn outcome event inside IPC_ESCALATE_SPAN_NAME with duration_millis = 0.
/// Arrange: wired fixture, UnresolvableLease HostOnly plan, and a HostProcessCompensationAlert product.
/// Act: arm telemetry capture and invoke escalate_incident with Fresh mismatched alert.
/// Assert: returns ValueRefusal ReceiptFormRefusal naming IncidentAlert, leaves clock invocation_count == 0, and records IPC_ESCALATE_SPAN_NAME with warn outcome event duration_millis == "0".
#[test]
fn escalate_refuses_mismatched_slot_form_ahead_of_clock_and_io() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 1_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 1_u8);
    let mismatched = build_raw_operator_escalation_alert_product(
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
        vec![OperatorEscalationEncodingVersion::V1.wire_code()],
    );

    // Act
    let guard = arm_adapter_telemetry();
    let result = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: mismatched,
            }),
        },
    ));
    let captured = guard.finish();

    // Assert
    let err = result.expect_err("mismatched form must refuse");
    assert_eq!(
        err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        err.refusal_detail(),
        Some(&OperatorEscalationRefusalDetail::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
        }),
    );
    assert_eq!(fixture.clock.snapshot().invocation_count, 0_u64);
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == IPC_ESCALATE_SPAN_NAME)
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("outcome") == Some("error")
            && e.field("duration_millis") == Some("0")
            && e.field("disposition") == Some(OperatorEscalationDisposition::ValueRefusal.name())
    }));
} // escalate_refuses_mismatched_slot_form_ahead_of_clock_and_io

/// Covers: XA-04, RO-05, BRANCH-ESCALATE-FRESH-DECODE-OR-DIGEST-REFUSED
/// Contract: escalate_incident rejects oversized raw alert encodings via decode_receipt, emits the setting-named event "max_operator_escalation_alert_encoded_bytes", and wraps OperatorEscalationDeclarationError unchanged inside IpcOperatorEscalationErrorCause::ProductCodec.
/// Arrange: wired fixture and raw HostProcessUnresolvableLease alert product exceeding MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES by 1 byte.
/// Act: arm telemetry capture and invoke escalate_incident.
/// Assert: returns ValueRefusal whose MemberSource downcasts to IpcOperatorEscalationError carrying ProductEncodingExceedsMaximum and emits "max_operator_escalation_alert_encoded_bytes".
#[test]
fn escalate_refuses_oversized_raw_alert_and_emits_setting_event() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 1_u64);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 2_u8);
    let oversized = build_raw_operator_escalation_alert_product(
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
        vec![
            OperatorEscalationEncodingVersion::V1.wire_code();
            MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1
        ],
    );

    // Act
    let guard = arm_adapter_telemetry();
    let result = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: oversized,
            }),
        },
    ));
    let captured = guard.finish();

    // Assert
    let err = result.expect_err("oversized alert must refuse");
    assert_eq!(
        err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(err.idempotency_key(), Some(key));
    let member_err = err
        .downcast_member_source_ref::<IpcOperatorEscalationError>()
        .expect("MemberSource must downcast to IpcOperatorEscalationError");
    assert_eq!(
        member_err.kind(),
        IpcOperatorEscalationErrorKind::ProductCodec
    );
    assert_eq!(member_err.call_phase(), IpcEscalationCallPhase::PreDispatch);
    assert!(matches!(
        member_err.declaration_error(),
        Some(OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum { .. })
    ));
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("setting") == Some("max_operator_escalation_alert_encoded_bytes")
    }));
} // escalate_refuses_oversized_raw_alert_and_emits_setting_event

/// Covers: XA-04, RO-05, BRANCH-ESCALATE-ALERT-FRAME-TOO-LARGE
/// Contract: outbound alert frame budget enforcement refuses payloads whose ESCALATION_IPC_FRAME_PREFIX_BYTES + wire_alert_bytes.len() overflows or exceeds max_alert_frame_bytes and emits "max_alert_frame_bytes".
/// Arrange: valid HostProcessUnresolvableLease alert diagnostic, ceiling MIN_ESCALATION_ALERT_FRAME_BYTES, oversized wire byte count 8_193, and overflowing usize::MAX.
/// Act: arm telemetry capture and invoke check_outbound_alert_frame_budget on both cases.
/// Assert: both return ValueRefusal carrying IpcOperatorEscalationErrorCause::AlertFrameTooLarge with diagnostic capability and job state, and emit "max_alert_frame_bytes".
#[test]
fn escalate_alert_frame_budget_refuses_oversized_and_overflowing_frames() {
    // Arrange
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 3_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);
    let view = alert
        .decode_receipt(
            operator_escalation_port::declaration::OperatorEscalationAlertProductReceiptParams {
                accepted_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            },
        )
        .expect("alert decodes");
    let diag = view.diagnostic();

    // Act
    let guard = arm_adapter_telemetry();
    let over_res = super::escalate::check_outbound_alert_frame_budget(
        8_193_usize,
        MIN_ESCALATION_ALERT_FRAME_BYTES,
        key,
        diag,
    );
    let overflow_res = super::escalate::check_outbound_alert_frame_budget(
        usize::MAX,
        MIN_ESCALATION_ALERT_FRAME_BYTES,
        key,
        diag,
    );
    let captured = guard.finish();

    // Assert
    for res in [over_res, overflow_res] {
        let err = res.expect_err("oversized/overflowing frame must refuse");
        assert_eq!(
            err.disposition(),
            OperatorEscalationDisposition::ValueRefusal
        );
        let member = err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .expect("MemberSource must be IpcOperatorEscalationError");
        assert!(matches!(
            member.cause(),
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                max_frame_bytes: MIN_ESCALATION_ALERT_FRAME_BYTES,
                ..
            }
        ));
        assert_eq!(member.escalated_capability(), Some(diag.failed_capability));
        assert_eq!(member.durable_job_state(), Some(diag.durable_job_state));
    }
    let setting_events = captured
        .events
        .iter()
        .filter(|e| e.field("setting") == Some("max_alert_frame_bytes"))
        .count();
    assert_eq!(setting_events, 2_usize);
} // escalate_alert_frame_budget_refuses_oversized_and_overflowing_frames

/// Covers: RO-05, BRANCH-ESCALATE-PRE-DISPATCH-CLOCK-ERROR
/// Contract: pre-dispatch injected clock failure preserves ClockError unchanged under IpcEscalationCallPhase::PreDispatch and DegradedDependencyKind::OsServiceManager ahead of store or IPC mutation.
/// Arrange: wired fixture with ClockPortSubstitute latched to ClockSubstituteFault::SourceUnavailable.
/// Act: invoke escalate_incident with a valid Fresh alert.
/// Assert: returns PreEffectFailure whose MemberSource preserves ClockError under PreDispatch Monotonic operation.
#[test]
fn escalate_preserves_pre_dispatch_clock_error() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let _ = fixture
        .clock
        .set_service_state(SetSubstituteServiceStateParams {
            service_state: ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            ),
        });
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 4_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);

    // Act
    let result = run_async(fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert,
            }),
        },
    ));

    // Assert
    let err = result.expect_err("clock failure must propagate");
    assert_eq!(
        err.disposition(),
        OperatorEscalationDisposition::PreEffectFailure
    );
    let member = err
        .downcast_member_source_ref::<IpcOperatorEscalationError>()
        .expect("MemberSource must be IpcOperatorEscalationError");
    assert!(matches!(
        member.cause(),
        IpcOperatorEscalationErrorCause::Clock {
            phase: IpcEscalationCallPhase::PreDispatch,
            operation: IpcEscalationClockOperation::Monotonic,
            ..
        }
    ));
    assert!(member.clock_error().is_some());
} // escalate_preserves_pre_dispatch_clock_error

/// Covers: XA-03, XA-04, RO-05, BRANCH-ESCALATE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED
/// Contract: local IPC connect failure (missing endpoint or cross-platform transport mismatch) confines OS errors under ConnectBeforeTransmit (PreEffectFailure) with zero raw endpoint leakage.
/// Arrange: adapter configured with a cross-platform transport mismatch endpoint and a wired fixture paused in ChannelUnavailableBeforeEffect.
/// Act: invoke escalate_incident on both adapters.
/// Assert: both return PreEffectFailure with IpcTransportPhase::ConnectBeforeTransmit and neither Display nor error text leaks the raw endpoint string.
#[test]
fn escalate_confines_connect_failure_and_transport_mismatch_without_endpoint_leak() {
    // Arrange
    let secret_endpoint_addr = if cfg!(windows) {
        "/run/chaintorrent/hidden-unix-path-7711.sock"
    } else {
        r"\\.\pipe\hidden-windows-pipe-7711"
    };
    let mismatched_transport = if cfg!(windows) {
        EscalationSinkTransportKind::UnixDomainSocket
    } else {
        EscalationSinkTransportKind::WindowsNamedPipe
    };
    let bad_endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
        transport: mismatched_transport,
        address: secret_endpoint_addr.to_owned(),
    })
    .expect("endpoint valid");
    let bad_settings =
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
            sink_endpoint: Some(bad_endpoint),
            ..Default::default()
        });
    let bad_decl = crate::declaration::build_ipc_operator_escalation_declaration(
        crate::declaration::IpcOperatorEscalationDeclarationOverrides {
            settings: Some(bad_settings),
            ..Default::default()
        },
    );
    let mismatch_adapter = build_ipc_operator_escalation_adapter(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            declaration: Some(bad_decl),
            ..Default::default()
        },
    );
    let paused_fixture = build_wired_fixture(None, None, 0_u64);
    let _ = paused_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect);
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 5_u8);
    let alert = make_host_unresolvable_alert(key, 1_u32);

    // Act
    let mismatch_res = run_async(mismatch_adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert.clone(),
            }),
        },
    ));
    let paused_res = run_async(paused_fixture.adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert,
            }),
        },
    ));

    // Assert
    for res in [mismatch_res, paused_res] {
        let err = res.expect_err("connect failure must return PreEffectFailure");
        assert_eq!(
            err.disposition(),
            OperatorEscalationDisposition::PreEffectFailure
        );
        assert!(!err.to_string().contains(secret_endpoint_addr));
        let member = err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .expect("MemberSource must be IpcOperatorEscalationError");
        assert!(
            matches!(
                member.cause(),
                IpcOperatorEscalationErrorCause::Transport {
                    phase: IpcTransportPhase::ConnectBeforeTransmit,
                    ..
                }
            ),
            "unexpected cause: {:?}",
            member.cause(),
        );
    }
} // escalate_confines_connect_failure_and_transport_mismatch_without_endpoint_leak

/// Covers: XA-03, XA-04, RO-05, BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED, BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS, BRANCH-ESCALATE-STORE-REFUSAL-OR-ERROR
/// Contract: Fresh escalation over both StageExecution and SagaRun keys commits durably, returns NewlyRecorded, replays as DeduplicatedReplay on repeat Fresh and ResumeByKey, maps KeyPayloadMismatch and unknown ResumeByKey accurately, and handles PostSettlementNotificationFailed with subsequent DeduplicatedReplay.
/// Arrange: wired fixture with auto_step_millis 2, StageExecution key, SagaRun key, and PostSettlementNotificationFailed key.
/// Act: arm telemetry capture and execute Fresh, repeat Fresh, ResumeByKey, KeyPayloadMismatch, unknown ResumeByKey, and PostSettlementNotificationFailed -> ResumeByKey.
/// Assert: receipts verify exact dispositions and monotonic duration telemetry, SagaRun derives its stage key cleanly, KeyPayloadMismatch and unknown ResumeByKey classify accurately, and PostSettlementNotificationFailed settles durably.
#[test]
fn escalate_commit_replay_saga_run_derivation_and_post_settlement_notification_failed() {
    // Arrange
    let fixture = build_wired_fixture(None, None, 2_u64);
    let exec_key = make_stage_key(IdempotencyScopeKind::StageExecution, 10_u8);
    let saga_key = make_stage_key(IdempotencyScopeKind::SagaRun, 11_u8);
    let notif_key = make_stage_key(IdempotencyScopeKind::StageExecution, 12_u8);
    let unknown_key = make_stage_key(IdempotencyScopeKind::StageExecution, 13_u8);
    let alert_1 = make_host_unresolvable_alert(exec_key, 1_u32);
    let alert_1_diff = make_host_unresolvable_alert(exec_key, 2_u32);
    let alert_saga = make_host_unresolvable_alert(saga_key, 1_u32);
    let alert_notif = make_host_unresolvable_alert(notif_key, 1_u32);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };

    // Act
    let guard = arm_adapter_telemetry();
    let fresh_out = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: exec_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert_1.clone(),
            }),
        },
    ))
    .expect("fresh escalation succeeds");
    let fresh_replay_out = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: exec_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert_1,
            }),
        },
    ))
    .expect("repeat fresh escalation replays deterministically");
    let replay_out = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: exec_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("resume replay succeeds");
    let mismatch_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: exec_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert_1_diff,
            }),
        },
    ))
    .expect_err("different payload under same key must refuse");
    let unknown_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: unknown_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unknown ResumeByKey must refuse");
    let saga_fresh = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: saga_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert_saga,
            }),
        },
    ))
    .expect("SagaRun key escalation derives child stage key and succeeds");
    let saga_replay = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: saga_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("SagaRun key ResumeByKey replays deterministically");

    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::PostSettlementNotificationFailed);
    let notif_err = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: notif_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: alert_notif,
            }),
        },
    ))
    .expect_err("PostSettlementNotificationFailed must return SettledPostEffectFailure");
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    let notif_replay = run_async(fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: notif_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("settled incident replays cleanly after PostSettlementNotificationFailed");
    let captured = guard.finish();

    // Assert
    let expected_form = OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded;
    let fresh_view = fresh_out
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("fresh receipt decodes");
    assert_eq!(
        fresh_view.record_disposition,
        EscalationRecordDisposition::NewlyRecorded
    );
    let fresh_replay_view = fresh_replay_out
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("repeat fresh receipt decodes");
    assert_eq!(
        fresh_replay_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    let replay_view = replay_out
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("replay receipt decodes");
    assert_eq!(
        replay_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert_eq!(
        mismatch_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::KeyPayload)
    );
    assert_eq!(
        unknown_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal
    );
    assert!(
        unknown_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::idempotency_store_error)
            .is_some()
    );
    let saga_view = saga_fresh
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("saga receipt decodes");
    assert_eq!(saga_view.idempotency_key, saga_key);
    let saga_replay_view = saga_replay
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("saga replay decodes");
    assert_eq!(
        saga_replay_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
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
    let notif_replay_view = notif_replay
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .expect("notif replay decodes");
    assert_eq!(
        notif_replay_view.record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::INFO
            && e.field("outcome") == Some("ok")
            && e.field("duration_millis") != Some("0")
    }));
} // escalate_commit_replay_saga_run_derivation_and_post_settlement_notification_failed
