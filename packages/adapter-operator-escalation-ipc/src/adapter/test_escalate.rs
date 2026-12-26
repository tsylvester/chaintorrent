//! Unit and telemetry-capture tests covering core intake, store, replay, and commit branches of [`super::IpcOperatorEscalationAdapter`] `escalate_incident` (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port_substitute::{
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
    SetSubstituteServiceStateParams,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
    RecordNotFoundContextOverrides, build_record_not_found_context,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationRecordDisposition, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
    OperatorEscalationEncodingVersion, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProductReceiptParams,
    build_raw_operator_escalation_alert_product,
};
use operator_escalation_port::error::{
    OperatorEscalationDisposition, OperatorEscalationTypedFailure,
};
use operator_escalation_port::port::{
    EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

use crate::error::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcTransportFailureKind, IpcTransportPhase,
};
use crate::settings::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, EscalationSinkEndpointOverrides,
    EscalationSinkTransportKind, IpcOperatorEscalationSettingsOverrides,
    MIN_ESCALATION_ALERT_FRAME_BYTES, build_escalation_sink_endpoint,
    build_ipc_operator_escalation_settings,
};

use super::interface::IPC_ESCALATE_SPAN_NAME;
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
};
use super::test_harness::{
    arm_adapter_telemetry, assert_member_cause_error, assert_refusal_escalation_error,
    build_wired_fixture, host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key,
    run_async,
};

/// Covers: XA-04@v5, RO-05@v3, BRANCH-ESCALATE-SLOT-FORM-REFUSED@v2
/// Contract: escalate_incident refuses plan-disagreeing alert forms ahead of decoding, clock reads, store custody, or IPC I/O and emits a warn outcome event inside IPC_ESCALATE_SPAN_NAME with zero duration fields.
/// Arrange: wired fixture, UnresolvableLease HostOnly plan, and a HostProcessCompensationAlert product.
/// Act: arm telemetry capture and invoke escalate_incident with Fresh mismatched alert.
/// Assert: matches the whole expected outer OperatorEscalationError (ValueRefusal ReceiptFormRefusal naming IncidentAlert), leaves clock invocation_count == 0, and records IPC_ESCALATE_SPAN_NAME with warn outcome event omitting duration_millis.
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
    assert_refusal_escalation_error(
        &err,
        OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(key),
        None,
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
            && e.field("duration_millis").is_none()
            && e.field("disposition") == Some(OperatorEscalationDisposition::ValueRefusal.name())
    }));
} // escalate_refuses_mismatched_slot_form_ahead_of_clock_and_io

/// Covers: XA-04@v5, RO-05@v3, BRANCH-ESCALATE-FRESH-DECODE-OR-DIGEST-REFUSED
/// Contract: escalate_incident rejects oversized raw alert encodings via decode_receipt, emits the setting-named event "max_operator_escalation_alert_encoded_bytes", and wraps OperatorEscalationDeclarationError unchanged inside IpcOperatorEscalationErrorCause::ProductCodec.
/// Arrange: wired fixture and raw HostProcessUnresolvableLease alert product exceeding MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES by 1 byte.
/// Act: arm telemetry capture and invoke escalate_incident.
/// Assert: matches the whole expected outer OperatorEscalationError (ValueRefusal) and whole downcast IpcOperatorEscalationError carrying ProductEncodingExceedsMaximum, and emits "max_operator_escalation_alert_encoded_bytes".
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
    assert_member_cause_error(
        &err,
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
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.field("setting") == Some("max_operator_escalation_alert_encoded_bytes")
    }));
} // escalate_refuses_oversized_raw_alert_and_emits_setting_event

/// Covers: XA-04@v5, RO-05@v3, BRANCH-ESCALATE-ALERT-FRAME-TOO-LARGE
/// Contract: outbound alert frame budget enforcement refuses payloads whose ESCALATION_IPC_FRAME_PREFIX_BYTES + wire_alert_bytes.len() overflows or exceeds max_alert_frame_bytes and emits "max_alert_frame_bytes".
/// Arrange: valid HostProcessUnresolvableLease alert diagnostic, ceiling MIN_ESCALATION_ALERT_FRAME_BYTES, oversized wire byte count 8_193, and overflowing usize::MAX.
/// Act: arm telemetry capture and invoke check_outbound_alert_frame_budget on both cases.
/// Assert: both match the whole expected outer OperatorEscalationError (ValueRefusal) and whole downcast IpcOperatorEscalationError carrying AlertFrameTooLarge with diagnostic capability and job state, and emit "max_alert_frame_bytes".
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
    for (res, expected_encoded) in [
        (over_res, ESCALATION_IPC_FRAME_PREFIX_BYTES + 8_193_usize),
        (overflow_res, usize::MAX),
    ] {
        let err = res.expect_err("oversized/overflowing frame must refuse");
        assert_member_cause_error(
            &err,
            Some(key),
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                encoded_bytes: expected_encoded,
                max_frame_bytes: MIN_ESCALATION_ALERT_FRAME_BYTES,
            },
            Some(diag.failed_capability),
            Some(diag.durable_job_state),
        );
    }
    let setting_events = captured
        .events
        .iter()
        .filter(|e| e.field("setting") == Some("max_alert_frame_bytes"))
        .count();
    assert_eq!(setting_events, 2_usize);
} // escalate_alert_frame_budget_refuses_oversized_and_overflowing_frames

/// Covers: RO-05@v3, XA-10@v3, BRANCH-ESCALATE-PRE-DISPATCH-CLOCK-ERROR@v2
/// Contract: pre-dispatch injected clock failure preserves ClockError unchanged under IpcEscalationCallPhase::PreDispatch and DegradedDependencyKind::OsServiceManager ahead of store or IPC mutation.
/// Arrange: wired fixture with ClockPortSubstitute latched to ClockSubstituteFault::SourceUnavailable.
/// Act: invoke escalate_incident with a valid Fresh alert.
/// Assert: matches the whole expected outer OperatorEscalationError (PreEffectFailure), whole downcast IpcOperatorEscalationError (PreDispatch WallClock ClockError), and nested ClockSubstituteError::InjectedFaultTriggered.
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
    let expected_clock_cause = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::WallClockSample,
    };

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
    assert_member_cause_error(
        &err,
        Some(key),
        IpcOperatorEscalationErrorCause::Clock {
            phase: IpcEscalationCallPhase::PreDispatch,
            operation: IpcEscalationClockOperation::WallClock,
            source: Box::new(ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_clock_cause),
            })),
        },
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );
    assert_eq!(
        err.downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::clock_error)
            .and_then(ClockError::downcast_member_source::<ClockSubstituteError>),
        Some(&expected_clock_cause),
    );
} // escalate_preserves_pre_dispatch_clock_error

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-ESCALATE-CONNECT-OR-PRE-DISPATCH-DEADLINE-FAILED@v2
/// Contract: local IPC connect failure (missing endpoint or cross-platform transport mismatch) confines OS errors under ConnectBeforeTransmit (PreEffectFailure) with zero raw endpoint leakage.
/// Arrange: adapter configured with a cross-platform transport mismatch endpoint and a wired fixture paused in ChannelUnavailableBeforeEffect.
/// Act: invoke escalate_incident on both adapters.
/// Assert: both match the whole expected outer OperatorEscalationError (PreEffectFailure) and whole downcast IpcOperatorEscalationError (ConnectBeforeTransmit EndpointMissing), and Display text omits the raw endpoint string.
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
    let bad_endpoint = build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(mismatched_transport),
        address: Some(secret_endpoint_addr.to_owned()),
    });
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
        assert!(!err.to_string().contains(secret_endpoint_addr));
        assert_member_cause_error(
            &err,
            Some(key),
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ConnectBeforeTransmit,
                failure_kind: IpcTransportFailureKind::EndpointMissing,
            },
            Some(EscalatedCapabilityKind::FilesystemCommit),
            Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        );
    }
} // escalate_confines_connect_failure_and_transport_mismatch_without_endpoint_leak

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, XA-10@v3, BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2, BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS@v2, BRANCH-ESCALATE-STORE-REFUSAL-OR-ERROR
/// Contract: Fresh escalation over both StageExecution and SagaRun keys commits durably, returns NewlyRecorded, replays as DeduplicatedReplay on repeat Fresh and ResumeByKey, maps KeyPayloadMismatch and unknown ResumeByKey accurately, and handles PostSettlementNotificationFailed with subsequent DeduplicatedReplay.
/// Arrange: wired fixture with auto_step_millis 2, StageExecution key, SagaRun key, and PostSettlementNotificationFailed key.
/// Act: arm telemetry capture and execute Fresh, repeat Fresh, ResumeByKey, KeyPayloadMismatch, unknown ResumeByKey, and PostSettlementNotificationFailed -> ResumeByKey.
/// Assert: receipts verify exact dispositions and outcome telemetry omitting duration_millis, SagaRun derives its stage key cleanly, and KeyPayloadMismatch, unknown ResumeByKey (with nested RecordNotFound IdempotencyStoreError), and PostSettlementNotificationFailed match their whole expected outer and member errors.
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

    // Act
    let guard = arm_adapter_telemetry();
    let fresh_out = escalate_fresh(&fixture.adapter, exec_key, alert_1.clone())
        .expect("fresh escalation succeeds");
    let fresh_replay_out = escalate_fresh(&fixture.adapter, exec_key, alert_1)
        .expect("repeat fresh escalation replays deterministically");
    let replay_out = escalate_resume(&fixture.adapter, exec_key).expect("resume replay succeeds");
    let mismatch_err = escalate_fresh(&fixture.adapter, exec_key, alert_1_diff)
        .expect_err("different payload under same key must refuse");
    let unknown_err = escalate_resume(&fixture.adapter, unknown_key)
        .expect_err("unknown ResumeByKey must refuse");
    let saga_fresh = escalate_fresh(&fixture.adapter, saga_key, alert_saga)
        .expect("SagaRun key escalation derives child stage key and succeeds");
    let saga_replay = escalate_resume(&fixture.adapter, saga_key)
        .expect("SagaRun key ResumeByKey replays deterministically");

    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::PostSettlementNotificationFailed);
    let notif_err = escalate_fresh(&fixture.adapter, notif_key, alert_notif)
        .expect_err("PostSettlementNotificationFailed must return SettledPostEffectFailure");
    let _ = fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    let notif_replay = escalate_resume(&fixture.adapter, notif_key)
        .expect("settled incident replays cleanly after PostSettlementNotificationFailed");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        decode_host_receipt(&fresh_out).record_disposition,
        EscalationRecordDisposition::NewlyRecorded,
    );
    assert_eq!(
        decode_host_receipt(&fresh_replay_out).record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert_eq!(
        decode_host_receipt(&replay_out).record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert_refusal_escalation_error(
        &mismatch_err,
        OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::DurableStore,
        Some(exec_key),
        Some(EscalatedCapabilityKind::FilesystemCommit),
    );
    let expected_unknown_store_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(RecordNotFoundContextOverrides {
                    namespace: Some(
                        fixture
                            .declaration
                            .idempotency_store_selection()
                            .plan_params()
                            .namespace()
                            .clone(),
                    ),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(unknown_key),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    assert_member_cause_error(
        &unknown_err,
        Some(unknown_key),
        IpcOperatorEscalationErrorCause::IdempotencyStore {
            phase: IpcEscalationCallPhase::PreDispatch,
            source: Box::new(expected_unknown_store_err),
        },
        None,
        None,
    );
    assert_eq!(decode_host_receipt(&saga_fresh).idempotency_key, saga_key);
    assert_eq!(
        decode_host_receipt(&saga_replay).record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert_member_cause_error(
        &notif_err,
        Some(notif_key),
        IpcOperatorEscalationErrorCause::NotificationDeliveryFailed,
        Some(EscalatedCapabilityKind::FilesystemCommit),
        Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    );
    assert_eq!(
        decode_host_receipt(&notif_replay).record_disposition,
        EscalationRecordDisposition::DeduplicatedReplay,
    );
    assert!(captured.events.iter().any(|e| {
        e.level == tracing::Level::INFO
            && e.field("outcome") == Some("ok")
            && e.field("duration_millis").is_none()
    }));
} // escalate_commit_replay_saga_run_derivation_and_post_settlement_notification_failed

fn escalate_fresh(
    adapter: &super::interface::IpcOperatorEscalationAdapter,
    idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    incident_alert: operator_escalation_port::declaration::OperatorEscalationAlertProduct,
) -> Result<
    operator_escalation_port::port::OperatorEscalationOutput,
    Box<operator_escalation_port::error::OperatorEscalationError>,
> {
    run_async(adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert,
            }),
        },
    ))
    .map_err(Box::new)
}

fn escalate_resume(
    adapter: &super::interface::IpcOperatorEscalationAdapter,
    idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
) -> Result<
    operator_escalation_port::port::OperatorEscalationOutput,
    Box<operator_escalation_port::error::OperatorEscalationError>,
> {
    run_async(adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .map_err(Box::new)
}

fn decode_host_receipt(
    output: &operator_escalation_port::port::OperatorEscalationOutput,
) -> operator_escalation_port::declaration::OperatorEscalationReceiptView {
    output
        .acknowledgement_receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
        })
        .expect("host receipt decodes")
}
