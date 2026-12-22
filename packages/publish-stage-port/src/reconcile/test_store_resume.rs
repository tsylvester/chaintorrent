//! Unit tests for `idempotency-store-port` `ResumeStageByKey` conflicts, mismatches, replayed failures, and already-settled replays in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};

use crate::declaration::PublishStageOperationKind;
use crate::error::{
    AmbiguousLiveLeaseConflictErrorParams, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
    PublishStageSettledOrValueDisposition, PublishStageSettledRefusalDetail,
    SettledRefusalErrorParams,
};

use super::test_harness::{
    ScriptedPublishPort, SeedLeaseParams, StoreHarness, block_on_future,
    build_payload_at_initial_clock,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageReconcileOutcome, PublishStageReconcilePayloadOverrides,
    PublishStageReconcileResolutionKind, reconcile_publish_stage,
};

/// Covers: XA-03, BRANCH-RECONCILE-STORE-LIVE-LEASE-CONFLICT
/// Contract: reconcile_publish_stage translates store LiveLeaseConflict into AmbiguousInFlightFailure/IdempotencyCustody/ReconcileInFlightPublicationLease and emits the timing_policy.lease_duration_millis policy event.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute holding an active unexpired lease and ScriptedPublishPort asserting zero port calls.
/// Arrange: seed an unexpired lease in IdempotencyStorePortSubstitute without advancing the virtual clock.
/// Act: invoke reconcile_publish_stage inside captured telemetry.
/// Assert: returns AmbiguousInFlightFailure LiveLeaseConflict, emits timing_policy.lease_duration_millis event, and performs zero port calls.
#[test]
fn live_lease_conflict_refuses_and_emits_lease_policy_event() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let _ = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: false,
    });
    let (port, port_state) = ScriptedPublishPort::new(None, None);
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());
    let expected_err = PublishStageError::from_ambiguous_live_lease_conflict(
        AmbiguousLiveLeaseConflictErrorParams {
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::IdempotencyCustody,
            recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        },
    );

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    assert_eq!(result, Err(expected_err));
    assert!(telemetry.events.iter().any(|e| {
        e.values()
            .any(|v| v == "timing_policy.lease_duration_millis")
    }));
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // live_lease_conflict_refuses_and_emits_lease_policy_event

/// Covers: XA-03, BRANCH-RECONCILE-STORE-KEY-PAYLOAD-MISMATCH
/// Contract: reconcile_publish_stage translates store KeyPayloadMismatch on ResumeStageByKey into ValueRefusal/IdempotencyCustody/KeyPayloadMismatch.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute holding a lapsed lease with a distinct recorded InputFingerprint.
/// Arrange: seed a lapsed lease with default fingerprint and pass a distinct expected_fingerprint in PublishStageReconcilePayload.
/// Act: invoke reconcile_publish_stage.
/// Assert: returns exact whole-error KeyPayloadMismatch ValueRefusal with zero port calls.
#[test]
fn key_payload_mismatch_translates_to_value_refusal() {
    // Arrange
    let store = StoreHarness::new();
    let distinct_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0xFE_u8; KEYED_DIGEST_BYTE_LENGTH],
        }),
    });
    let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
        expected_fingerprint: Some(Some(distinct_fp)),
        ..Default::default()
    });
    let _ = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let (port, port_state) = ScriptedPublishPort::new(None, None);
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());
    let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::ValueRefusal,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
        unconsumed_single_use_inputs: Vec::new(),
    });

    // Act
    let result = block_on_future(reconcile_publish_stage(&deps, params, payload));

    // Assert
    assert_eq!(result, Err(expected_err));
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // key_payload_mismatch_translates_to_value_refusal

/// Covers: XA-03, BRANCH-RECONCILE-STORE-REPLAYED-FAILURE
/// Contract: reconcile_publish_stage narrows a stored ObservedServiceSettlement ReplayedFailure onto PublishStageRefusalDetail::ReplayedFailure under SettledPostEffectFailure without reconstructing any error code.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute settled with a data-only ObservedServiceSettlement record.
/// Arrange: acquire a lease and settle it directly with RevertedOnServiceState in IdempotencyStorePortSubstitute.
/// Act: invoke reconcile_publish_stage for the settled key.
/// Assert: returns exact whole-error ReplayedFailure carrying the exact ObservedSettlementOutcome with zero port calls.
#[test]
fn replayed_failure_narrows_observed_settlement_outcome() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let (token, fingerprint) = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: false,
    });
    let observed = store.settle_observed_refusal_directly(
        payload.idempotency_key,
        token,
        fingerprint,
        ObservedSettlementFactKind::RevertedOnServiceState,
    );
    let (port, port_state) = ScriptedPublishPort::new(None, None);
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());
    let expected_err = PublishStageError::from_settled_refusal(SettledRefusalErrorParams {
        disposition: PublishStageSettledOrValueDisposition::SettledPostEffect,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
        recovery_action: PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        detail: PublishStageSettledRefusalDetail::ReplayedFailure { outcome: observed },
    });

    // Act
    let result = block_on_future(reconcile_publish_stage(&deps, params, payload));

    // Assert
    assert_eq!(result, Err(expected_err));
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // replayed_failure_narrows_observed_settlement_outcome

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY
/// Contract: reconcile_publish_stage returns AlreadySettledReplay directly from durable storage without calling observe_settlement or invoke, emitting resolution_kind = "already_settled_replay" and duration_millis = 0.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute holding an already-settled OutputProducts record and ScriptedPublishPort asserting zero port calls.
/// Arrange: seed and settle a stage record directly in IdempotencyStorePortSubstitute.
/// Act: invoke reconcile_publish_stage inside captured telemetry.
/// Assert: returns AlreadySettledReplay matching stage_key, emits resolution_kind = "already_settled_replay" with duration_millis = 0, and performs zero port calls.
#[test]
fn already_settled_replay_returns_retained_record_without_port_calls() {
    // Arrange
    let store = StoreHarness::new();
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x31_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
        idempotency_key: Some(key),
        ..Default::default()
    });
    let (token, fingerprint) = store.seed_lease(SeedLeaseParams {
        stage_key: key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: false,
    });
    store.settle_output_directly(
        key,
        token,
        fingerprint,
        OutputSlotCustodyMode::PublicMultiUse,
    );
    let (port, port_state) = ScriptedPublishPort::new(None, None);
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    let outcome = result.expect("already settled record must replay cleanly");
    assert_eq!(
        outcome.resolution_kind(),
        PublishStageReconcileResolutionKind::AlreadySettledReplay
    );
    assert_eq!(outcome.stage_key(), key);
    match outcome {
        PublishStageReconcileOutcome::AlreadySettledReplay(replay) => {
            assert_eq!(
                replay.settled_replay.outcome_record.stage_key(),
                key.into_stage_idempotency_key()
            );
        }
        PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected AlreadySettledReplay")
        }
    }
    assert!(telemetry.events.iter().any(|e| {
        e.get("resolution_kind").map(String::as_str) == Some("already_settled_replay")
            && e.get("duration_millis").map(String::as_str) == Some("0")
    }));
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // already_settled_replay_returns_retained_record_without_port_calls
