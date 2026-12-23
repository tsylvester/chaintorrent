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

/// Covers: XA-03, XA-04, RO-05, BRANCH-TRY-NEW-VALID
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
    fn invoke<'a>(
        &'a self,
        params: clock_port::port::ClockPortParams,
        payload: clock_port::port::ClockPortPayload,
    ) -> clock_port::port::ClockCallFuture<'a> {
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
        self.inner.invoke(params, payload)
    }
}

/// Covers: XA-03, XA-04, BRANCH-ESCALATE-OUTCOME-SETTLEMENT-ERROR
/// Contract: a clock failure occurring after the sink acknowledges a receipt preserves ClockError unchanged under IpcEscalationCallPhase::OutcomeSettlement (AmbiguousInFlightFailure).
/// Arrange: adapter wired with FailOnNthClockPort failing on call #3 (the post-ack WallClockSample right before SettleStageOutcome).
/// Act: invoke escalate_incident with a valid Fresh alert against a healthy local IPC sink.
/// Assert: returns AmbiguousInFlightFailure whose MemberSource preserves ClockError under IpcEscalationCallPhase::OutcomeSettlement.
#[test]
fn escalate_preserves_outcome_settlement_clock_error_after_sink_ack() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use clock_port::call::{CallClockDeps, WiredClockMember};
    use clock_port::declaration::{
        ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
        ClockRequestForm,
    };
    use clock_port::port_substitute::{
        ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
        DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
    };
    use idempotency_store_port::call::{
        IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember,
    };
    use idempotency_store_port::declaration::{
        IdempotencyStoreIdentifier, build_idempotency_store_declaration,
    };
    use idempotency_store_port::port::IIdempotencyStorePort;
    use idempotency_store_port::port_substitute::{
        IdempotencyStorePortSubstituteConstructorParamsOverrides,
        build_idempotency_store_port_substitute,
    };
    use operator_escalation_port::error::OperatorEscalationDisposition;
    use operator_escalation_port::port::{
        EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
        OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
    };
    use operator_escalation_port::reconcile::{
        EscalationDigestKeyMaterialOverrides, build_escalation_digest_key_material,
    };

    use crate::declaration::{
        IpcOperatorEscalationDeclarationOverrides, build_ipc_operator_escalation_declaration,
    };
    use crate::error::{IpcEscalationCallPhase, IpcOperatorEscalationError};
    use crate::settings::{
        IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
    };

    use super::interface::{
        IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
    };
    use super::mock_sink::LocalIpcEscalationSinkFixture;
    use super::test_harness::{
        host_unresolvable_plan, make_host_unresolvable_alert, make_stage_key, run_async,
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
    let digest_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides::default());
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
            ..Default::default()
        },
    ));
    let store_cloned = Arc::clone(&store);
    let store_port: Arc<dyn IIdempotencyStorePort> = store_cloned;
    let idempotency_store = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_port,
            },
        )]),
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("clock decl valid");
    let inner_clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: 0_u64,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("clock sub valid");
    let clock = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(FailOnNthClockPort {
                    inner: inner_clock,
                    fail_on_call: 3_usize,
                    calls: AtomicUsize::new(0_usize),
                }),
            },
        )]),
    };
    let adapter =
        IpcOperatorEscalationAdapter::try_new(IpcOperatorEscalationAdapterConstructorParams {
            declaration,
            member_declaration_override: None,
            digest_witness,
            idempotency_store,
            clock,
        })
        .expect("adapter valid");
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 70_u8);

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
    assert_eq!(
        err.disposition(),
        OperatorEscalationDisposition::AmbiguousInFlightFailure,
    );
    let member = err
        .downcast_member_source_ref::<IpcOperatorEscalationError>()
        .expect("MemberSource must be IpcOperatorEscalationError");
    assert_eq!(
        member.call_phase(),
        IpcEscalationCallPhase::OutcomeSettlement
    );
    assert!(member.clock_error().is_some());
} // escalate_preserves_outcome_settlement_clock_error_after_sink_ack

/// Covers: XA-03, XA-04, BRANCH-ESCALATE-IN-FLIGHT-TRANSPORT-DEADLINE-OR-CANCEL, BRANCH-ESCALATE-OBSERVED-REJECTION-SETTLED
/// Contract: in-flight deadline emits "call_deadline_millis" (AmbiguousInFlightFailure), ObservedRejectionSettled settles a data-only outcome so subsequent ResumeByKey returns ReplayedFailure, and lapsed in-flight leases recover from the bounded in-process cache.
/// Arrange: paused-clock fixture with 100 ms call deadline holding connections open, a fixture transitioning to ObservedServiceRejectionSettled, and a fixture interrupted in flight then lapsed.
/// Act: trigger in-flight timeout, observed rejection -> ResumeByKey replay, and interrupted -> lapse -> ResumeByKey recovery while capturing telemetry.
/// Assert: timeout returns CallDeadlineElapsed and emits "call_deadline_millis"; observed rejection returns SettledPostEffectFailure then ReplayedSettlement; lapsed recovery returns HostUnresolvableLeaseRecorded.
#[test]
fn escalate_handles_in_flight_deadline_observed_rejection_and_lapsed_cache_recovery() {
    use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
    use idempotency_store_port::port_substitute::{
        AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
    };
    use operator_escalation_port::declaration::OperatorEscalationReceiptFormDescriptor;
    use operator_escalation_port::error::{
        OperatorEscalationDisposition, OperatorEscalationRefusalKind,
    };
    use operator_escalation_port::port::{
        EscalateIncidentParams, EscalateIncidentPayload, IOperatorEscalationPort,
        OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
    };
    use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

    use crate::error::{
        IpcOperatorEscalationError, IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
    };
    use crate::settings::MIN_ESCALATION_CALL_DEADLINE_MILLIS;

    use super::mock_sink::ScriptedSinkFault;
    use super::test_harness::{
        arm_adapter_telemetry, build_wired_fixture, host_unresolvable_plan,
        make_host_unresolvable_alert, make_stage_key, run_async, run_async_paused,
    };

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
    assert_eq!(
        timeout_err.disposition(),
        OperatorEscalationDisposition::AmbiguousInFlightFailure,
    );
    assert_eq!(
        timeout_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::kind),
        Some(IpcOperatorEscalationErrorKind::CallDeadlineElapsed),
    );
    assert!(timeout_captured.events.iter().any(|e| {
        e.level == tracing::Level::WARN && e.field("setting") == Some("call_deadline_millis")
    }));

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
    assert_eq!(
        rej_err.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure,
    );
    assert!(matches!(
        rej_err
            .downcast_member_source_ref::<IpcOperatorEscalationError>()
            .map(IpcOperatorEscalationError::cause),
        Some(IpcOperatorEscalationErrorCause::ObservedRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied
        })
    ));
    assert_eq!(
        replay_rej_err.disposition(),
        OperatorEscalationDisposition::ValueRefusal,
    );
    assert_eq!(
        replay_rej_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::ReplayedSettlement),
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
