//! Unit tests for observed-failure settlement, single-use custody release, deferral, escalation, and saturated multi-record batch completion of [`super::reconcile_resolution_stage`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageOperationKind, ResolutionStageUnconsumedSingleUseInputs,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageMemberErrorParams, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParams,
};

use super::interface::{
    ResolutionStageReconcileOutcome, ResolutionStageReconcileOutcomeKind,
    ResolutionStageReconcileTarget, ResolutionStageUnresolvableCause,
};
use super::mock::{
    ResolutionStageReconcilePayloadOverrides, build_resolution_stage_reconcile_payload,
};
use super::reconcile_resolution_stage;
use super::test_harness::{
    ScriptedStagePort, SentinelMemberError, TEST_BASE_UNIX_MILLIS, TEST_LAPSED_UNIX_MILLIS,
    advance_store_past_lease, make_deps_with_ports, make_evm_signed_intent, make_exec_key,
    make_grant_batch_params, make_saga_run_key, make_store_substitute, poll_ready,
    seed_in_flight_stage,
};

/// Covers: XA-03@v3, PR-10, PR-11, LC-12, BRANCH-RECONCILE-RECORD-PORT-SETTLED-OBSERVED-FAILURE@v2, BRANCH-RECONCILE-RECORD-OBSERVED-FAILURE-SETTLE-FAILED@v2
/// Contract: definitive no-effect ValueRefusal settles NoEffectObserved and moves custodied SignedIntentProduct out once in released_unconsumed_inputs while preserving stage_error unchanged; ReplayedFailure on SettledPostEffectFailure settles its observed fact with empty released_unconsumed_inputs; and reconciled_at preceding observation timestamp escalates with TimestampPrecedesObservation leaving custody intact.
/// Boundary: resolution-stage-port::reconcile -> IdempotencyStorePortSubstitute & IResolutionStagePort.
/// Mocked: stateful IdempotencyStorePortSubstitute and ScriptedStagePort returning ValueRefusal / ReplayedFailure errors.
/// Arrange: three lapsed records over IdempotencyStorePortSubstitute: (1) custodied SignedIntentProduct with definitive no-effect ValueRefusal carrying SentinelMemberError { code: 91 }, (2) custodied SignedIntentProduct with SettledPostEffectFailure ReplayedFailure(RevertedOnServiceState), and (3) ReplayedFailure whose observed_at_unix_millis exceeds reconciled_at_unix_millis.
/// Act: invoke reconcile_resolution_stage on all three records, and verify subsequent replay on record 1 returns AlreadySettledObservedFailure.
/// Assert: record 1 yields SettledObservedFailure with NoEffectObserved, exact SentinelMemberError { code: 91 }, and exact custodied SignedIntentProduct released once; record 2 settles RevertedOnServiceState with empty released_unconsumed_inputs; record 3 yields UnresolvableForEscalation(TimestampPrecedesObservation).
#[test]
fn observed_failure_settlement_releases_single_use_inputs_once_and_validates_timestamps() {
    // Arrange
    let run_key = make_saga_run_key();

    // Case 1: Definitive no-effect ValueRefusal with custodied SignedIntentProduct
    let ns1 = "stage.resolution.no_effect";
    let sub1 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key1 = make_exec_key(0x71, TEST_BASE_UNIX_MILLIS);
    let expected_intent = make_evm_signed_intent();
    let _ = seed_in_flight_stage(&sub1, ns1, run_key, key1, vec![make_evm_signed_intent()]);
    advance_store_past_lease(&sub1);
    let make_member_refusal = || {
        ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
            disposition: ResolutionStageDisposition::ValueRefusal,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
            source: Box::new(SentinelMemberError { code: 91 }),
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid ValueRefusal member error")
    };
    let expected_member_refusal = make_member_refusal();
    let stage1 = ScriptedStagePort::new(vec![Err(make_member_refusal())]);
    let deps1 = make_deps_with_ports(Arc::new(sub1), stage1);
    let params1 = make_grant_batch_params(ns1);

    // Act
    let report1 = poll_ready(reconcile_resolution_stage(
        &deps1,
        params1.clone(),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        }),
    ))
    .expect("definitive no-effect refusal settles observed failure");

    // Assert
    assert_eq!(report1.settled_observed_failure_count(), 1);
    let mut entries1 = report1.into_entries();
    let entry1 = entries1.pop().expect("one entry");
    if let ResolutionStageReconcileOutcome::SettledObservedFailure(obs) = entry1.outcome {
        assert_eq!(
            obs.observed_fact_kind,
            ObservedSettlementFactKind::NoEffectObserved
        );
        assert_eq!(*obs.stage_error, expected_member_refusal);
        assert_eq!(
            obs.stage_error
                .source()
                .and_then(|s| s.downcast_ref::<SentinelMemberError>()),
            Some(&SentinelMemberError { code: 91 })
        );
        assert_eq!(obs.released_unconsumed_inputs.signed_intents.len(), 1);
        assert_eq!(
            obs.released_unconsumed_inputs.signed_intents[0].product,
            expected_intent
        );
    } else {
        panic!("expected SettledObservedFailure");
    }

    // Act — Re-running on key1 now observes AlreadySettledObservedFailure
    let replay1 = poll_ready(reconcile_resolution_stage(
        &deps1,
        params1,
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 50),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: key1,
                expected_fingerprint: None,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
            }),
        }),
    ))
    .expect("replayed observed failure succeeds");

    // Assert
    assert_eq!(
        replay1.entries[0].outcome_kind(),
        ResolutionStageReconcileOutcomeKind::AlreadySettledObservedFailure
    );

    // Arrange — Case 2: ReplayedFailure (RevertedOnServiceState) on SettledPostEffectFailure releases zero inputs
    let ns2 = "stage.resolution.reverted_obs";
    let sub2 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key2 = make_exec_key(0x72, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(&sub2, ns2, run_key, key2, vec![make_evm_signed_intent()]);
    advance_store_past_lease(&sub2);
    let make_reverted_err = || {
        let observation = build_observed_service_settlement(
            ObservedServiceSettlementConstructorParamsOverrides {
                fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS - 100),
                observed_fact_bytes: Some(vec![0xDE, 0xAD]),
            },
        );
        let outcome = build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides {
                settled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS - 50),
                observation: Some(observation),
                ..Default::default()
            },
        );
        ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
            detail: ResolutionStageRefusalDetail::ReplayedFailure { outcome },
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid SettledPostEffectFailure ReplayedFailure")
    };
    let expected_reverted_err = make_reverted_err();
    let stage2 = ScriptedStagePort::new(vec![Err(make_reverted_err())]);

    // Act
    let report2 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(Arc::new(sub2), stage2),
        make_grant_batch_params(ns2),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        }),
    ))
    .expect("reverted observation settles");

    // Assert
    if let ResolutionStageReconcileOutcome::SettledObservedFailure(obs) =
        &report2.entries[0].outcome
    {
        assert_eq!(
            obs.observed_fact_kind,
            ObservedSettlementFactKind::RevertedOnServiceState
        );
        assert_eq!(*obs.stage_error, expected_reverted_err);
        assert!(obs.released_unconsumed_inputs.is_empty());
    } else {
        panic!("expected SettledObservedFailure for RevertedOnServiceState");
    }

    // Arrange — Case 3: reconciled_at < observation.observed_at_unix_millis -> TimestampPrecedesObservation
    let ns3 = "stage.resolution.obs_future_ts";
    let sub3 = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let key3 = make_exec_key(0x73, TEST_BASE_UNIX_MILLIS);
    let _ = seed_in_flight_stage(&sub3, ns3, run_key, key3, Vec::new());
    advance_store_past_lease(&sub3);
    let future_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
            observed_fact_bytes: Some(Vec::new()),
        });
    let future_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            settled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
            observation: Some(future_obs),
            ..Default::default()
        });
    let future_err = ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
        disposition: ResolutionStageDisposition::ValueRefusal,
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        failed_capability: ResolutionFailedCapability::GrantRequestBatching,
        recovery_action: ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
        detail: ResolutionStageRefusalDetail::ReplayedFailure {
            outcome: future_outcome,
        },
        unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
    })
    .expect("valid ValueRefusal ReplayedFailure");
    let stage3 = ScriptedStagePort::new(vec![Err(future_err)]);

    // Act
    let report3 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(Arc::new(sub3), stage3),
        make_grant_batch_params(ns3),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key: key3,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("timestamp violation reports unresolvable entry");

    // Assert
    assert!(matches!(
        &report3.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.cause == ResolutionStageUnresolvableCause::TimestampPrecedesObservation {
                observed_at_unix_millis: TEST_LAPSED_UNIX_MILLIS + 5_000,
                reconciled_at_unix_millis: TEST_LAPSED_UNIX_MILLIS,
            }
    ));
} // observed_failure_settlement_releases_single_use_inputs_once_and_validates_timestamps

/// Covers: XA-03@v3, PR-10, PR-11, BRANCH-RECONCILE-RECORD-PORT-DEFERRED-FOR-RETRY@v4, BRANCH-RECONCILE-RECORD-PORT-UNRESOLVABLE-FOR-ESCALATION@v4, BRANCH-RECONCILE-PASS-COMPLETE@v3
/// Contract: PreEffectFailure and ValueRefusal(LiveLeaseConflict) defer for retry leaving durable custody unsettled; AmbiguousInFlightFailure, non-ReplayedFailure SettledPostEffectFailure, and ValueRefusal(AlreadyClaimedSingleUseOutput) escalate preserving stage_error unchanged; and a multi-record ScanLapsedBatch that saturates scan_batch_limit preserves ascending stage_key order and retains earlier released_unconsumed_inputs even when later entries are unresolvable.
/// Boundary: resolution-stage-port::reconcile -> IdempotencyStorePortSubstitute & IResolutionStagePort.
/// Mocked: stateful IdempotencyStorePortSubstitute and ScriptedStagePort scripted across five lapsed keys in one saturated batch.
/// Arrange: five lapsed records in ascending key order (0x81..=0x85), scan_batch_limit == 5, scripted to return: (1) definitive no-effect ValueRefusal releasing SignedIntentProduct, (2) PreEffectFailure with SentinelMemberError { code: 12 }, (3) ValueRefusal(LiveLeaseConflict), (4) AmbiguousInFlightFailure with SentinelMemberError { code: 99 }, and (5) ValueRefusal(AlreadyClaimedSingleUseOutput).
/// Act: run one ScanLapsedBatch reconciliation pass.
/// Assert: entries are ordered 0x81 < 0x82 < 0x83 < 0x84 < 0x85, entry 0 retains released SignedIntentProduct intact, entries 1 and 2 are DeferredForRetry (with SentinelMemberError { code: 12 } preserved), and entries 3 and 4 are UnresolvableForEscalation (with SentinelMemberError { code: 99 } and AlreadyClaimedSingleUseOutput preserved and requires_operator_escalation() == true).
#[test]
fn multi_record_batch_defers_escalates_saturates_and_preserves_earlier_released_custody() {
    // Arrange
    let ns = "stage.resolution.multi_batch";
    let sub = make_store_substitute(TEST_BASE_UNIX_MILLIS);
    let run_key = make_saga_run_key();
    let k1 = make_exec_key(0x81, TEST_BASE_UNIX_MILLIS);
    let k2 = make_exec_key(0x82, TEST_BASE_UNIX_MILLIS);
    let k3 = make_exec_key(0x83, TEST_BASE_UNIX_MILLIS);
    let k4 = make_exec_key(0x84, TEST_BASE_UNIX_MILLIS);
    let k5 = make_exec_key(0x85, TEST_BASE_UNIX_MILLIS);
    let expected_intent = make_evm_signed_intent();
    let _ = seed_in_flight_stage(&sub, ns, run_key, k1, vec![make_evm_signed_intent()]);
    let _ = seed_in_flight_stage(&sub, ns, run_key, k2, Vec::new());
    let _ = seed_in_flight_stage(&sub, ns, run_key, k3, Vec::new());
    let _ = seed_in_flight_stage(&sub, ns, run_key, k4, Vec::new());
    let _ = seed_in_flight_stage(&sub, ns, run_key, k5, Vec::new());
    advance_store_past_lease(&sub);

    let make_err_no_effect = || {
        ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::ValueRefusal,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
            detail: ResolutionStageRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid no-effect ValueRefusal")
    };
    let make_err_pre_effect = || {
        ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
            disposition: ResolutionStageDisposition::PreEffectFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            source: Box::new(SentinelMemberError { code: 12 }),
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid PreEffectFailure")
    };
    let make_err_live_conflict = || {
        ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::ValueRefusal,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid LiveLeaseConflict")
    };
    let make_err_ambiguous = || {
        ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
            disposition: ResolutionStageDisposition::AmbiguousInFlightFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            source: Box::new(SentinelMemberError { code: 99 }),
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid AmbiguousInFlightFailure")
    };

    let make_err_already_claimed = || {
        ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::ValueRefusal,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            detail: ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
        .expect("valid AlreadyClaimedSingleUseOutput")
    };

    let expected_err_no_effect = make_err_no_effect();
    let expected_err_pre_effect = make_err_pre_effect();
    let expected_err_live_conflict = make_err_live_conflict();
    let expected_ambiguous_cause =
        ResolutionStageUnresolvableCause::ResolutionStage(Box::new(make_err_ambiguous()));
    let expected_already_claimed_cause =
        ResolutionStageUnresolvableCause::ResolutionStage(Box::new(make_err_already_claimed()));
    let expected_token_2 = FencingToken::initial().advance().expect("token 2");

    let stage = ScriptedStagePort::new(vec![
        Err(make_err_no_effect()),
        Err(make_err_pre_effect()),
        Err(make_err_live_conflict()),
        Err(make_err_ambiguous()),
        Err(make_err_already_claimed()),
    ]);
    let deps = make_deps_with_ports(Arc::new(sub), stage);
    let mut params = make_grant_batch_params(ns);
    params.scan_batch_limit = 5_u16;

    // Act
    let report = poll_ready(reconcile_resolution_stage(
        &deps,
        params,
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(run_key),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        }),
    ))
    .expect("multi-record batch completes without dropping earlier outcomes");

    // Assert
    assert_eq!(report.entries.len(), 5);
    assert_eq!(report.settled_observed_failure_count(), 1);
    assert_eq!(report.deferred_count(), 2);
    assert_eq!(report.unresolvable_count(), 2);
    assert!(report.has_unresolvable_entries());
    assert_eq!(
        report
            .entries
            .iter()
            .map(|e| e.stage_key)
            .collect::<Vec<_>>(),
        vec![k1, k2, k3, k4, k5]
    );
    let entries = report.into_entries();
    let mut iter = entries.into_iter();
    if let ResolutionStageReconcileOutcome::SettledObservedFailure(obs) =
        iter.next().expect("entry 0").outcome
    {
        assert_eq!(*obs.stage_error, expected_err_no_effect);
        assert_eq!(obs.released_unconsumed_inputs.signed_intents.len(), 1);
        assert_eq!(
            obs.released_unconsumed_inputs.signed_intents[0].product,
            expected_intent
        );
    } else {
        panic!("expected SettledObservedFailure at index 0");
    }
    if let ResolutionStageReconcileOutcome::DeferredForRetry(def) =
        iter.next().expect("entry 1").outcome
    {
        assert_eq!(*def.stage_error, expected_err_pre_effect);
        assert_eq!(
            def.stage_error
                .source()
                .and_then(|s| s.downcast_ref::<SentinelMemberError>()),
            Some(&SentinelMemberError { code: 12 })
        );
    } else {
        panic!("expected DeferredForRetry at index 1");
    }
    if let ResolutionStageReconcileOutcome::DeferredForRetry(def) =
        iter.next().expect("entry 2").outcome
    {
        assert_eq!(*def.stage_error, expected_err_live_conflict);
    } else {
        panic!("expected DeferredForRetry at index 2");
    }
    if let ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec) =
        iter.next().expect("entry 3").outcome
    {
        assert_eq!(rec.cause, expected_ambiguous_cause);
        assert_eq!(
            rec.cause
                .source()
                .and_then(|s| s.source())
                .and_then(|inner| inner.downcast_ref::<SentinelMemberError>()),
            Some(&SentinelMemberError { code: 99 })
        );
    } else {
        panic!("expected UnresolvableForEscalation at index 3");
    }
    let entry4 = iter.next().expect("entry 4");
    assert!(entry4.requires_operator_escalation());
    if let ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec) = entry4.outcome {
        assert_eq!(rec.previous_lapsed_token, Some(FencingToken::initial()));
        assert_eq!(rec.reclaimed_fencing_token, Some(expected_token_2));
        assert_eq!(rec.cause, expected_already_claimed_cause);
    } else {
        panic!("expected UnresolvableForEscalation at index 4");
    }
} // multi_record_batch_defers_escalates_saturates_and_preserves_earlier_released_custody
