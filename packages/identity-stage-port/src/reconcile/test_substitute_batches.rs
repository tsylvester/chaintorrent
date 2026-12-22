//! Unit tests exercising stateful [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] virtual-clock lease expiry, mixed 5-kind batches, cursor pagination, and cancel safety for [`super::reconcile_lapsed_identity_stage_leases`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonceConstructorParamsOverrides, build_caip2_chain_id, build_intent_nonce,
};

use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityStageOutput, IdentityStageUnconsumedInputs,
    build_bound_identity_output,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
    IdentityStagePostEffectMemberOutcome, IdentityStagePreEffectDisposition,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
    IdentityStageRecoveryAction, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParams, IdentityStageSettledRecoveryAction,
    StubIdentityStageMemberError, StubIdentityStageMemberErrorParamsOverrides,
    build_stub_identity_stage_member_error,
};

use super::interface::{
    IdentityStageEscalationReason, IdentityStageReconcileEntryKind,
    IdentityStageReconcileEntryOutcome,
};
use super::mock::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    INITIAL_VIRTUAL_CLOCK_MILLIS, LEASE_EXPIRY_ADVANCE_MILLIS, ScriptedIdentityStagePort,
    advance_substitute_clock, build_healthy_store_substitute, capture_tracing, expect_escalation,
    make_stage_key, poll_ready, seed_in_flight_stage_lease, wire_reconcile_deps,
};

/// Covers: XA-03, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, LC-13, X33, BRANCH-RECONCILE-ENTRY-SETTLED-OBSERVED-FAILURE, BRANCH-RECONCILE-ENTRY-SETTLED-ALREADY-CLAIMED, BRANCH-RECONCILE-ENTRY-DEFERRED-LIVE-LEASE-CONFLICT, BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION, BRANCH-RECONCILE-BATCH-COMPLETE
/// Contract: a mixed batch over stateful `IdempotencyStorePortSubstitute` with virtual-clock expiry classifies all five entry kinds and all four port-error dispositions accurately, preserves opaque member-source downcasting, respects `next_cursor`, and emits setting-named lease and batch events.
/// Arrange: stateful `IdempotencyStorePortSubstitute` seeded with 9 lapsed `BindIdentity` stage leases advanced past `lease_duration_millis` via virtual clock, `max_lapsed_records_per_pass = 8` (yielding `next_cursor = Some(key_8)`), and a scripted stage port returning all five entry outcomes and all four port-error dispositions.
/// Act: drop an unpolled future, invoke `reconcile_lapsed_identity_stage_leases` under `capture_tracing` for pass 1, then run paginated pass 2 using `report.next_cursor`.
/// Assert: dropping unpolled future performs zero calls; pass 1 returns 8 entries in ascending key order with counts `(1, 1, 1, 1, 4)`, `next_cursor = Some(key_8)`, opaque member errors downcast intact, setting-named events fire without leaking secrets; pass 2 settles entry 9 with `next_cursor = None`.
#[test]
fn reconcile_classifies_mixed_batch_over_stateful_substitute_with_virtual_clock_and_pagination() {
    // Arrange
    let substitute = build_healthy_store_substitute();
    let params = build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
        max_lapsed_records_per_pass: Some(8),
        ..Default::default()
    });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        issued_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
        ..Default::default()
    });
    let evm_caip2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(1),
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let keys: Vec<_> = (1_u8..=9_u8)
        .map(|seed| make_stage_key(seed, INITIAL_VIRTUAL_CLOCK_MILLIS))
        .collect();
    for (idx, &stage_key) in keys.iter().enumerate() {
        let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
            counter: Some(u64::try_from(idx).expect("idx fits u64").saturating_add(1)),
            ..Default::default()
        });
        let dedup = ServiceDeduplicationIdentity::try_new(
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: evm_caip2.clone(),
                acting_principal: evm_principal.clone(),
                action_kind: IntentActionKind::BindHandshakeKey,
                intent_nonce: nonce,
            },
        )
        .expect("valid ChainIntent dedup identity");
        seed_in_flight_stage_lease(
            &substitute,
            &params.store_plan_params,
            run_key,
            stage_key,
            Some(dedup),
        );
    }
    advance_substitute_clock(&substitute, LEASE_EXPIRY_ADVANCE_MILLIS);

    let settled_output_0 = IdentityStageOutput::BoundIdentity(build_bound_identity_output(
        BoundIdentityOutputOverrides::default(),
    ));
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let pre_err_stub =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("pre_effect_stub_secret".to_owned()),
            detail_code: Some(11),
        });
    let settled_err_stub =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("settled_post_stub_secret".to_owned()),
            detail_code: Some(22),
        });
    let ambiguous_err_stub =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("ambiguous_in_flight_stub_secret".to_owned()),
            detail_code: Some(33),
        });
    let settled_output_8 = IdentityStageOutput::BoundIdentity(build_bound_identity_output(
        BoundIdentityOutputOverrides::default(),
    ));
    let stage_port = ScriptedIdentityStagePort::new(vec![
        Ok(settled_output_0),
        Err(IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                    outcome: observed_outcome.clone(),
                },
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
            },
        )),
        Err(IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
            },
        )),
        Err(IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                failed_capability: IdentityStageFailedCapability::IdempotencyCustody,
            },
        )),
        Err(IdentityStageError::pre_effect_refusal(
            IdentityStagePreEffectRefusalParams {
                detail: IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            },
        )),
        Err(IdentityStageError::from_pre_effect_member_source(
            IdentityStagePreEffectMemberErrorParams {
                disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
                recovery_action:
                    IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
                member_source: Box::new(pre_err_stub.clone()),
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            },
        )),
        Err(IdentityStageError::from_post_effect_member_source(
            IdentityStagePostEffectMemberErrorParams {
                outcome: IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                    recovery_action: IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback,
                },
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
                member_source: Box::new(settled_err_stub.clone()),
            },
        )),
        Err(IdentityStageError::from_post_effect_member_source(
            IdentityStagePostEffectMemberErrorParams {
                outcome: IdentityStagePostEffectMemberOutcome::AmbiguousInFlight,
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
                member_source: Box::new(ambiguous_err_stub.clone()),
            },
        )),
        Ok(settled_output_8.clone()),
    ]);
    let deps = wire_reconcile_deps(Arc::new(substitute), None, stage_port.clone(), None);
    let pass_1_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    run_key: Some(run_key),
                    call_started_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 9_500),
                },
            )),
            ..Default::default()
        });

    // Act — drop unpolled future first to verify cancel safety leaves zero calls
    let dropped_future =
        reconcile_lapsed_identity_stage_leases(&deps, params.clone(), pass_1_payload);
    drop(dropped_future);
    assert!(stage_port.recorded_calls().is_empty());

    let (pass_1, spans_1, events_1) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            params.clone(),
            pass_1_payload,
        ))
    });
    let report_1 = pass_1.expect("pass 1 completes cleanly");
    let pass_2_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(pass_1_payload.execution_context),
            resume_after_key: Some(report_1.next_cursor),
            ..Default::default()
        });
    let report_2 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params,
        pass_2_payload,
    ))
    .expect("pass 2 completes cleanly");

    // Assert — pass 1
    assert_eq!(
        report_1.observed_at_unix_millis,
        INITIAL_VIRTUAL_CLOCK_MILLIS + LEASE_EXPIRY_ADVANCE_MILLIS
    );
    assert_eq!(report_1.scanned_count, 8);
    assert_eq!(report_1.settled_output_count, 1);
    assert_eq!(report_1.settled_observed_failure_count, 1);
    assert_eq!(report_1.settled_already_claimed_count, 1);
    assert_eq!(report_1.deferred_live_lease_count, 1);
    assert_eq!(report_1.escalated_count, 4);
    assert_eq!(report_1.next_cursor, Some(keys[7]));
    assert!(
        report_1
            .entries
            .windows(2)
            .all(|pair| pair[0].stage_key < pair[1].stage_key)
    );
    assert_eq!(
        report_1.entries[0].outcome.kind(),
        IdentityStageReconcileEntryKind::SettledOutput
    );
    assert_eq!(
        report_1.entries[1].outcome,
        IdentityStageReconcileEntryOutcome::SettledObservedFailure {
            outcome: observed_outcome,
            recovery_action: IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
        }
    );
    assert_eq!(
        report_1.entries[2].outcome,
        IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed {
            recovery_action: IdentityStageRecoveryAction::UseExistingSettledOutput,
        }
    );
    assert_eq!(
        report_1.entries[3].outcome,
        IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict
    );
    let expected_port_escalations: [(
        usize,
        IdentityStageEscalationReason,
        Option<StubIdentityStageMemberError>,
    ); 4] = [
        (4, IdentityStageEscalationReason::StageValueRefusal, None),
        (
            5,
            IdentityStageEscalationReason::PreEffectMemberFailure,
            Some(pre_err_stub),
        ),
        (
            6,
            IdentityStageEscalationReason::SettledPostEffectMemberFailure,
            Some(settled_err_stub),
        ),
        (
            7,
            IdentityStageEscalationReason::AmbiguousInFlightMemberFailure,
            Some(ambiguous_err_stub),
        ),
    ];
    for (idx, expected_reason, expected_stub) in expected_port_escalations {
        let cand = expect_escalation(&report_1.entries[idx].outcome);
        assert_eq!(cand.escalation_reason, expected_reason);
        assert!(cand.cause.port_error().is_some());
        assert_eq!(
            cand.downcast_member_source_ref::<StubIdentityStageMemberError>(),
            expected_stub.as_ref()
        );
    }
    assert!(spans_1.iter().any(|s| s.name == "identity_stage_reconcile"));
    assert!(events_1.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("timing_policy.lease_duration_millis")
    }));
    assert!(events_1.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("declaration.max_scan_batch_records")
    }));
    assert!(events_1.iter().any(|e| {
        e.fields.get("duration_millis").map(String::as_str) == Some("500")
            && e.fields.get("scanned_count").map(String::as_str) == Some("8")
    }));
    assert!(
        !events_1
            .iter()
            .any(|e| e.fields.values().any(|v| v.contains("stub_secret")))
    );

    // Assert — pass 2
    assert_eq!(report_2.scanned_count, 1);
    assert_eq!(report_2.settled_output_count, 1);
    assert_eq!(report_2.next_cursor, None);
    assert_eq!(report_2.entries[0].stage_key, keys[8]);
    assert_eq!(
        report_2.entries[0].outcome,
        IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(settled_output_8))
    );
    assert!(
        stage_port
            .recorded_calls()
            .iter()
            .all(|call| call.was_resume_by_key)
    );
} // reconcile_classifies_mixed_batch_over_stateful_substitute_with_virtual_clock_and_pagination
