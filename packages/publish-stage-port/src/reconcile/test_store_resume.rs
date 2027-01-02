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
use super::{
    PublishStageReconcileOutcome, PublishStageReconcilePayloadOverrides,
    PublishStageReconcileResolutionKind, reconcile_publish_stage,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-LIVE-LEASE-CONFLICT@v3
/// Contract: reconcile_publish_stage translates store LiveLeaseConflict into AmbiguousInFlightFailure/IdempotencyCustody/ReconcileInFlightPublicationLease.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute holding an active unexpired lease and ScriptedPublishPort asserting zero port calls.
/// Arrange: seed an unexpired lease in IdempotencyStorePortSubstitute without advancing the virtual clock.
/// Act: invoke reconcile_publish_stage.
/// Assert: returns AmbiguousInFlightFailure LiveLeaseConflict and performs zero port calls.
#[test]
fn live_lease_conflict_refuses_before_port_calls() {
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
    let result = block_on_future(reconcile_publish_stage(&deps, params, payload));

    // Assert
    assert_eq!(result, Err(expected_err));
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // live_lease_conflict_refuses_before_port_calls

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-KEY-PAYLOAD-MISMATCH@v3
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

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-REPLAYED-FAILURE@v4
/// Contract: reconcile_publish_stage narrows a stored ObservedServiceSettlement ReplayedFailure onto PublishStageRefusalDetail::ReplayedFailure without reconstructing any error code, mapping NoEffectObserved to ValueRefusal/AlignPlanDeclarationAndRetry and CounterpartyStateOccupied, DeadlineElapsedUnfulfilled, and RevertedOnServiceState to SettledPostEffectFailure/InspectMemberDiagnosticsAndEscalate.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute settled with data-only ObservedServiceSettlement records across all four ObservedSettlementFactKind variants and ScriptedPublishPort asserting zero port calls.
/// Arrange: four settled stage records spanning ObservedSettlementFactKind::ALL (NoEffectObserved, CounterpartyStateOccupied, DeadlineElapsedUnfulfilled, RevertedOnServiceState) paired with their expected narrowed disposition and recovery action.
/// Act: invoke reconcile_publish_stage for each settled stage key.
/// Assert: case table covers ObservedSettlementFactKind::ALL in order, and each case returns exact whole-error ReplayedFailure carrying its ObservedSettlementOutcome, mapped disposition, and mapped recovery action with zero port calls.
#[test]
fn replayed_failure_narrows_observed_settlement_outcome() {
    // Arrange
    let specs = [
        (
            "no_effect_observed",
            0x21_u8,
            ObservedSettlementFactKind::NoEffectObserved,
            PublishStageSettledOrValueDisposition::ValueRefusal,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        ),
        (
            "counterparty_state_occupied",
            0x22_u8,
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            PublishStageSettledOrValueDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            "deadline_elapsed_unfulfilled",
            0x23_u8,
            ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
            PublishStageSettledOrValueDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            "reverted_on_service_state",
            0x24_u8,
            ObservedSettlementFactKind::RevertedOnServiceState,
            PublishStageSettledOrValueDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
    ];
    let covered_facts = specs.map(|(_, _, fact_kind, _, _)| fact_kind);
    let mut prepared = Vec::with_capacity(specs.len());
    for (case_name, corr_byte, fact_kind, disposition, recovery_action) in specs {
        let store = StoreHarness::new();
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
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
        let observed = store.settle_observed_refusal_directly(key, token, fingerprint, fact_kind);
        let (port, port_state) = ScriptedPublishPort::new(None, None);
        let deps = store.build_deps_with_port(port, None);
        let params = store.build_params(Default::default());
        let expected_err = PublishStageError::from_settled_refusal(SettledRefusalErrorParams {
            disposition,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::IdempotencyCustody,
            recovery_action,
            detail: PublishStageSettledRefusalDetail::ReplayedFailure { outcome: observed },
        });
        prepared.push((case_name, deps, params, payload, expected_err, port_state));
    }

    // Act
    let mut outcomes = Vec::with_capacity(prepared.len());
    for (case_name, deps, params, payload, expected_err, port_state) in prepared {
        let result = block_on_future(reconcile_publish_stage(&deps, params, payload));
        outcomes.push((case_name, result, expected_err, port_state));
    }

    // Assert
    assert_eq!(covered_facts, ObservedSettlementFactKind::ALL);
    for (case_name, result, expected_err, port_state) in outcomes {
        assert_eq!(result, Err(expected_err), "case: {case_name}");
        let guard = port_state.lock().unwrap();
        assert!(guard.observe_calls.is_empty(), "case: {case_name}");
        assert!(guard.invoke_calls.is_empty(), "case: {case_name}");
    }
} // replayed_failure_narrows_observed_settlement_outcome

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, FF-09@v3, XA-03@v3, BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v3
/// Contract: reconcile_publish_stage returns AlreadySettledReplay directly from durable storage without calling observe_settlement or invoke.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute holding an already-settled OutputProducts record and ScriptedPublishPort asserting zero port calls.
/// Arrange: seed and settle a stage record directly in IdempotencyStorePortSubstitute.
/// Act: invoke reconcile_publish_stage.
/// Assert: returns AlreadySettledReplay matching stage_key and performs zero port calls.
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
    let result = block_on_future(reconcile_publish_stage(&deps, params, payload));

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
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // already_settled_replay_returns_retained_record_without_port_calls
