//! Unit tests verifying framing width constants and bounded in-process pending-alert cache eviction for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use operator_escalation_port::declaration::OperatorEscalationAlertFormDescriptor;

use super::interface::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, IPC_ESCALATION_WIRE_VERSION_V1,
    IPC_REQUEST_HEADER_PAYLOAD_BYTES, IPC_RESPONSE_STATUS_PAYLOAD_BYTES,
    MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES, SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL,
};
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
};
use super::test_harness::TEST_INITIAL_UNIX_MILLIS;

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-TRY-NEW-VALID
/// Contract: framing constants match exact V1 wire widths and the bounded in-process pending-alert cache never exceeds MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES (256), evicting the oldest entry first.
/// Arrange: validated IpcOperatorEscalationAdapter and MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES + 2 distinct StageIdempotencyKey entries.
/// Act: insert all entries into the adapter's pending-alert cache and probe the oldest and newest keys.
/// Assert: framing constants match exact widths, the oldest two keys were evicted, and the newest key remains cached.
#[test]
fn framing_constants_and_bounded_pending_alert_cache_evict_oldest_entries() {
    // Arrange
    let adapter = build_ipc_operator_escalation_adapter(
        IpcOperatorEscalationAdapterConstructorParamsOverrides::default(),
    );
    let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH],
        },
    })
    .expect("fingerprint valid");
    let make_key = |idx: u16| -> StageIdempotencyKey {
        let lo = u8::try_from(idx & 0x00FF_u16).unwrap_or(1_u8);
        let hi = u8::try_from((idx >> 8) & 0x00FF_u16).unwrap_or(1_u8);
        let mut corr = [1_u8; CORRELATION_ID_BYTE_LENGTH];
        corr[0] = lo.max(1_u8);
        corr[1] = hi.saturating_add(1_u8);
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: corr,
            stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(u64::from(idx)),
        })
        .expect("key valid")
    };

    // Act
    let total = u16::try_from(MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES + 2_usize).expect("fits u16");
    let mut keys = Vec::with_capacity(usize::from(total));
    for idx in 0_u16..total {
        let key = make_key(idx);
        adapter.cache_pending_alert(
            key,
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            fp,
            vec![1_u8, 2_u8, 3_u8],
        );
        keys.push(key);
    }
    let oldest_0 = adapter.get_pending_alert(keys[0]);
    let oldest_1 = adapter.get_pending_alert(keys[1]);
    let kept_2 = adapter.get_pending_alert(keys[2]);
    let newest = adapter.get_pending_alert(keys[keys.len() - 1]);

    // Assert
    assert_eq!(IPC_ESCALATION_WIRE_VERSION_V1, 1_u8);
    assert_eq!(IPC_REQUEST_HEADER_PAYLOAD_BYTES, 189_usize);
    assert_eq!(IPC_RESPONSE_STATUS_PAYLOAD_BYTES, 11_usize);
    assert_eq!(ESCALATION_IPC_FRAME_PREFIX_BYTES, 4_usize);
    assert_eq!(
        SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL,
        b"adapter.operator_escalation_ipc.stage_lease",
    );
    assert!(oldest_0.is_none());
    assert!(oldest_1.is_none());
    assert!(kept_2.is_some());
    assert!(newest.is_some());
} // framing_constants_and_bounded_pending_alert_cache_evict_oldest_entries

/// Clock port wrapper failing on the Nth invocation to deterministically exercise OutcomeSettlement clock errors after sink commit.
struct FailOnNthClockPort {
    inner: clock_port::port_substitute::ClockPortSubstitute,
    fail_on_call: usize,
    calls: std::sync::atomic::AtomicUsize,
}

impl clock_port::port::IClockPort for FailOnNthClockPort {
    fn read(
        &self,
        params: clock_port::port::ClockPortParams,
        payload: clock_port::port::ClockPortPayload,
    ) -> clock_port::port::ClockPortReturn {
        let call_index = self
            .calls
            .fetch_add(1_usize, std::sync::atomic::Ordering::SeqCst)
            .saturating_add(1_usize);
        if call_index == self.fail_on_call {
            let _ = self.inner.enqueue_fault(
                clock_port::port_substitute::EnqueueSubstituteFaultParams {
                    fault: clock_port::port_substitute::ClockSubstituteFault::SourceUnavailable,
                },
            );
        }
        self.inner.read(params, payload)
    }

    fn wait_retry<'a>(
        &'a self,
        params: clock_port::port::ClockPortParams,
        payload: clock_port::port::ClockPortPayload,
    ) -> clock_port::port::ClockCallFuture<'a> {
        self.inner.wait_retry(params, payload)
    }
}

/// Covers: XA-03@v2, XA-04@v4, XA-10@v3, BRANCH-ESCALATE-OUTCOME-SETTLEMENT-ERROR@v2
/// Contract: a clock failure occurring after the sink acknowledges a receipt preserves ClockError unchanged under IpcEscalationCallPhase::OutcomeSettlement (AmbiguousInFlightFailure).
/// Arrange: adapter built with build_ipc_operator_escalation_adapter overriding declaration and clock with FailOnNthClockPort failing on call #2 (the post-ack WallClockSample right before SettleStageOutcome).
/// Act: invoke escalate_incident with a valid Fresh alert against a healthy local IPC sink.
/// Assert: matches the whole expected outer OperatorEscalationError (AmbiguousInFlightFailure), whole downcast IpcOperatorEscalationError (OutcomeSettlement WallClock ClockError), and nested ClockSubstituteError::InjectedFaultTriggered.
#[test]
fn escalate_preserves_outcome_settlement_clock_error_after_sink_ack() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicUsize;

    use clock_port::call::{
        CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
        build_wired_clock_member,
    };
    use clock_port::declaration::{
        ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
        ClockRequestForm, build_clock_declaration,
    };
    use clock_port::error::{
        ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
    };
    use clock_port::port_substitute::{
        ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteError, ClockSubstituteFault,
        build_clock_port_substitute,
    };
    use operator_escalation_port::declaration::{
        EscalatedCapabilityKind, EscalatedDurableJobState,
    };
    use operator_escalation_port::port::{
        EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
        OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
    };

    use crate::declaration::{
        IpcOperatorEscalationDeclarationOverrides, build_ipc_operator_escalation_declaration,
    };
    use crate::error::{
        IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
        IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorParams,
    };
    use crate::settings::{
        IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
    };

    use super::mock_sink::LocalIpcEscalationSinkFixture;
    use super::test_harness::{
        assert_member_escalation_error, host_unresolvable_plan, make_host_unresolvable_alert,
        make_stage_key, run_async,
    };

    // Arrange
    let sink = LocalIpcEscalationSinkFixture::start(TEST_INITIAL_UNIX_MILLIS).expect("sink starts");
    let settings = build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
        sink_endpoint: Some(sink.endpoint().clone()),
        ..Default::default()
    });
    let declaration =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(settings),
            ..Default::default()
        });
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        ..Default::default()
    });
    let inner_clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_wall_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
        auto_step_millis: Some(0_u64),
        couple_retry_wait_to_wall_clock: Some(false),
        ..Default::default()
    });
    let clock = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(FailOnNthClockPort {
                    inner: inner_clock,
                    fail_on_call: 2_usize,
                    calls: AtomicUsize::new(0_usize),
                }),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let adapter = build_ipc_operator_escalation_adapter(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            declaration: Some(declaration),
            clock: Some(clock),
            ..Default::default()
        },
    );
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 70_u8);
    let expected_clock_cause = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::WallClockSample,
    };
    let expected_member = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
        cause: IpcOperatorEscalationErrorCause::Clock {
            phase: IpcEscalationCallPhase::OutcomeSettlement,
            operation: IpcEscalationClockOperation::WallClock,
            source: Box::new(ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_clock_cause),
            })),
        },
        escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
        durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    });

    // Act
    let err = run_async(adapter.escalate_incident(
        EscalateIncidentParams {
            plan_params: host_unresolvable_plan(),
        },
        EscalateIncidentPayload {
            idempotency_key: key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(key, 1_u32),
            }),
        },
    ))
    .expect_err("post-ack clock error must surface under OutcomeSettlement");

    // Assert
    assert_member_escalation_error(&err, Some(key), &expected_member);
    assert_eq!(
        err.downcast_member_source_ref::<IpcOperatorEscalationError>()
            .and_then(IpcOperatorEscalationError::clock_error)
            .and_then(
                clock_port::error::ClockError::downcast_member_source::<ClockSubstituteError>
            ),
        Some(&expected_clock_cause),
    );
} // escalate_preserves_outcome_settlement_clock_error_after_sink_ack

/// Covers: XA-03@v2, XA-04@v4, XA-10@v3, BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL@v2, BRANCH-ESCALATE-OBSERVED-REJECTION-SETTLED@v2
/// Contract: in-flight deadline emits "call_deadline_millis" (AmbiguousInFlightFailure), post-reclaim connect faults stay ActiveFrameExchange (AmbiguousInFlightFailure), ObservedRejectionSettled settles a data-only outcome so subsequent ResumeByKey returns ReplayedFailure, and lapsed in-flight leases recover from the bounded in-process cache.
/// Arrange: paused-clock fixture with 100 ms call deadline holding connections open, a missing endpoint probed under ActiveFrameExchange, a fixture transitioning to ObservedServiceRejectionSettled, and a fixture interrupted in flight then lapsed.
/// Act: trigger in-flight timeout, post-reclaim ActiveFrameExchange connect fault, observed rejection -> ResumeByKey replay, and interrupted -> lapse -> ResumeByKey recovery while capturing telemetry.
/// Assert: timeout matches whole outer/member CallDeadlineElapsed and emits "call_deadline_millis"; post-reclaim connect fault produces ActiveFrameExchange EndpointMissing; observed rejection matches whole outer/member ObservedRejectionSettled then whole ReplayedFailure; lapsed recovery returns HostUnresolvableLeaseRecorded.
#[test]
fn escalate_handles_in_flight_deadline_observed_rejection_and_lapsed_cache_recovery() {
    use boundary_wrappers::idempotency_primitives::{
        FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
        ObservedSettlementFactKind, ObservedSettlementOutcome,
        ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
    };
    use idempotency_store_port::port_substitute::{
        AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
    };
    use operator_escalation_port::declaration::{
        DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
        OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor,
    };
    use operator_escalation_port::error::{
        OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
    };
    use operator_escalation_port::port::{
        EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
        OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
    };
    use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

    use crate::error::{
        IpcEscalationCallPhase, IpcOperatorEscalationError, IpcOperatorEscalationErrorCause,
        IpcOperatorEscalationErrorParams, IpcTransportFailureKind, IpcTransportPhase,
    };
    use crate::settings::MIN_ESCALATION_CALL_DEADLINE_MILLIS;

    use super::mock_sink::ScriptedSinkFault;
    use super::test_harness::{
        arm_adapter_telemetry, assert_member_escalation_error, assert_refusal_escalation_error,
        build_wired_fixture, host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key,
        run_async, run_async_paused,
    };
    use super::transport::connect_local_ipc;

    // Arrange
    let timeout_fixture =
        build_wired_fixture(Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS), None, 0_u64);
    timeout_fixture
        .sink
        .set_scripted_fault(Some(ScriptedSinkFault::HoldOpenUntilClientCloses));
    let timeout_key = make_stage_key(IdempotencyScopeKind::StageExecution, 20_u8);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let expected_timeout_member =
        IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
            cause: IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                deadline_millis: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
            },
            escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
            durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        });

    // Act (in-flight deadline under paused tokio clock)
    let guard = arm_adapter_telemetry();
    let timeout_err = run_async_paused(timeout_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: timeout_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(timeout_key, 1_u32),
            }),
        },
    ))
    .expect_err("held connection must trip call deadline");
    let timeout_captured = guard.finish();

    // Assert (in-flight deadline)
    assert_member_escalation_error(&timeout_err, Some(timeout_key), &expected_timeout_member);
    assert!(timeout_captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("call_deadline_millis")
    }));

    // Act & Assert (post-reclaim ActiveFrameExchange connect failure stays AmbiguousInFlightFailure)
    let _ = timeout_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect);
    let in_flight_connect_err = run_async(connect_local_ipc(
        timeout_fixture.sink.endpoint(),
        std::time::Duration::from_millis(MIN_ESCALATION_CALL_DEADLINE_MILLIS),
        MIN_ESCALATION_CALL_DEADLINE_MILLIS,
        IpcTransportPhase::ActiveFrameExchange,
    ))
    .err();
    assert_eq!(
        in_flight_connect_err,
        Some(IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ActiveFrameExchange,
            failure_kind: IpcTransportFailureKind::EndpointMissing,
        }),
    );

    // Arrange & Act (ObservedRejectionSettled -> ReplayedFailure)
    let rej_fixture = build_wired_fixture(None, None, 0_u64);
    let _ = rej_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::ObservedServiceRejectionSettled);
    let rej_key = make_stage_key(IdempotencyScopeKind::StageExecution, 21_u8);
    let rej_err = run_async(rej_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: rej_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(rej_key, 1_u32),
            }),
        },
    ))
    .expect_err("observed rejection must return SettledPostEffectFailure");
    let _ = rej_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    let replay_rej_err = run_async(rej_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: rej_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("replayed observed rejection must return ReplayedFailure");

    // Assert (ObservedRejectionSettled -> ReplayedFailure)
    let expected_rej_member = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
        cause: IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        },
        escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
        durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    });
    assert_member_escalation_error(&rej_err, Some(rej_key), &expected_rej_member);
    let expected_obs =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            observed_fact_bytes: Vec::new(),
        })
        .expect("observed settlement valid");
    let expected_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            observation: expected_obs,
        })
        .expect("observed outcome valid");
    assert_refusal_escalation_error(
        &replay_rej_err,
        OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            outcome: expected_outcome,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        DegradedDependencyKind::LocalIpcChannel,
        Some(rej_key),
        None,
    );

    // Arrange & Act (interrupted in flight -> lapse -> ResumeByKey recovery from cache)
    let rec_fixture = build_wired_fixture(None, None, 0_u64);
    let rec_key = make_stage_key(IdempotencyScopeKind::StageExecution, 23_u8);
    let _ = rec_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord);
    let _ = run_async(rec_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: rec_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: make_host_unresolvable_alert(rec_key, 1_u32),
            }),
        },
    ))
    .expect_err("interrupted in flight");
    let _ = rec_fixture
        .sink
        .transition_state(OperatorEscalationSubstituteState::Healthy);
    let lease_ms = rec_fixture
        .declaration
        .idempotency_store_selection()
        .timing_policy()
        .lease_duration_millis();
    let _ = rec_fixture.store.advance_virtual_clock(
        AdvanceSubstituteClockParams {
            delta_millis: lease_ms,
        },
        AdvanceSubstituteClockPayload,
    );
    let recovered = run_async(rec_fixture.adapter.escalate_incident(
        params,
        EscalateIncidentPayload {
            idempotency_key: rec_key,
            envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("lapsed lease recovers from bounded cache");

    // Assert (lapsed cache recovery)
    assert_eq!(
        recovered.acknowledgement_receipt.form_descriptor(),
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
    );
} // escalate_handles_in_flight_deadline_observed_rejection_and_lapsed_cache_recovery

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-ESCALATE-SETTLED-REPLAY-SUCCESS@v2, BRANCH-ESCALATE-STORE-REFUSAL-OR-ERROR, BRANCH-ESCALATE-COMMIT-SUCCESS-OR-POST-SETTLEMENT-NOTIFICATION-FAILED@v2
/// Contract: rapid back-to-back SettledReplay, ResumeByKey, and KeyPayloadMismatch calls that drop unused local IPC connections leave the local IPC sink listener active for immediate follow-up Fresh and ResumeByKey calls.
/// Arrange: wired fixture with a settled seed key (seed_alert, mismatch_alert) and a follow-up StageExecution key (follow_alert).
/// Act: run a burst of 12 consecutive SettledReplay Fresh, ResumeByKey, and KeyPayloadMismatch calls, then immediately invoke Fresh and ResumeByKey on the follow-up key.
/// Assert: every burst SettledReplay returns DeduplicatedReplay, every KeyPayloadMismatch matches whole outer ValueRefusal KeyPayloadMismatch, and the follow-up Fresh and ResumeByKey return NewlyRecorded and DeduplicatedReplay.
#[test]
fn escalate_survives_burst_of_unused_connection_drops_before_fresh_and_resume() {
    use operator_escalation_port::declaration::{
        DegradedDependencyKind, EscalatedCapabilityKind, EscalationRecordDisposition,
        OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor,
        OperatorEscalationReceiptProductReceiptParams,
    };
    use operator_escalation_port::error::OperatorEscalationTypedFailure;
    use operator_escalation_port::port::{
        EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
        OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
    };

    use super::test_harness::{
        assert_refusal_escalation_error, build_wired_fixture, host_unresolvable_plan,
        make_host_unresolvable_alert, make_stage_key, run_async,
    };

    // Arrange
    let fixture = build_wired_fixture(None, None, 0_u64);
    let seed_key = make_stage_key(IdempotencyScopeKind::StageExecution, 30_u8);
    let follow_key = make_stage_key(IdempotencyScopeKind::StageExecution, 31_u8);
    let seed_alert = make_host_unresolvable_alert(seed_key, 1_u32);
    let mismatch_alert = make_host_unresolvable_alert(seed_key, 2_u32);
    let follow_alert = make_host_unresolvable_alert(follow_key, 1_u32);
    let params = EscalateIncidentParams {
        plan_params: host_unresolvable_plan(),
    };
    let receipt_params = OperatorEscalationReceiptProductReceiptParams {
        accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
    };
    let disp = |out: &operator_escalation_port::port::OperatorEscalationOutput| {
        out.acknowledgement_receipt
            .decode_receipt(receipt_params)
            .expect("receipt decodes")
            .record_disposition
    };
    let invoke = |idempotency_key, envelope| {
        run_async(fixture.adapter.escalate_incident(
            params,
            EscalateIncidentPayload {
                idempotency_key,
                envelope,
            },
        ))
        .map_err(Box::new)
    };
    let seeded = invoke(
        seed_key,
        OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
            incident_alert: seed_alert.clone(),
        }),
    )
    .expect("seed escalation commits");

    // Act
    let mut replay_dispositions = Vec::new();
    let mut mismatch_errors = Vec::new();
    for _ in 0_u8..4_u8 {
        let fresh_replay = invoke(
            seed_key,
            OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: seed_alert.clone(),
            }),
        )
        .expect("repeat fresh settled replay succeeds");
        replay_dispositions.push(disp(&fresh_replay));

        let resume_replay = invoke(seed_key, OperatorEscalationInvocationEnvelope::ResumeByKey)
            .expect("resume settled replay succeeds");
        replay_dispositions.push(disp(&resume_replay));

        let mismatch_err = invoke(
            seed_key,
            OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: mismatch_alert.clone(),
            }),
        )
        .expect_err("key payload mismatch must refuse");
        mismatch_errors.push(mismatch_err);
    }
    let follow_fresh = invoke(
        follow_key,
        OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
            incident_alert: follow_alert,
        }),
    )
    .expect("follow-up fresh escalation succeeds immediately after unused-drop burst");
    let follow_resume = invoke(
        follow_key,
        OperatorEscalationInvocationEnvelope::ResumeByKey,
    )
    .expect("follow-up resume replay succeeds");

    // Assert
    assert_eq!(disp(&seeded), EscalationRecordDisposition::NewlyRecorded);
    assert_eq!(replay_dispositions.len(), 8_usize);
    assert!(
        replay_dispositions
            .iter()
            .all(|d| *d == EscalationRecordDisposition::DeduplicatedReplay),
    );
    assert_eq!(mismatch_errors.len(), 4_usize);
    for err in &mismatch_errors {
        assert_refusal_escalation_error(
            err,
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            DegradedDependencyKind::DurableStore,
            Some(seed_key),
            Some(EscalatedCapabilityKind::FilesystemCommit),
        );
    }
    assert_eq!(
        disp(&follow_fresh),
        EscalationRecordDisposition::NewlyRecorded
    );
    assert_eq!(
        disp(&follow_resume),
        EscalationRecordDisposition::DeduplicatedReplay
    );
} // escalate_survives_burst_of_unused_connection_drops_before_fresh_and_resume
