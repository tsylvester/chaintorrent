//! Unit tests covering key-only rerun error classification (transient/conflict propagation, definitive refusal settlement, and ambiguous/post-effect escalation) for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::build_idempotency_outcome_record_form;

use crate::acceptance::{DeliveryStageOutputFormsOverrides, build_delivery_stage_output_forms};
use crate::declaration::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageFinalityMode, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, build_delivery_stage_finality_declaration,
};
use crate::error::{
    AmbiguousInFlightMemberErrorParamsOverrides, DeliveryStageError,
    LiveLeaseConflictErrorParamsOverrides, PreEffectDeliveryDisposition,
    PreEffectMemberErrorParamsOverrides, ReplayedFailureDisposition,
    ReplayedFailureErrorParamsOverrides, SettledPostEffectMemberErrorParamsOverrides,
    build_ambiguous_in_flight_member_error_params, build_delivery_stage_member_error,
    build_live_lease_conflict_error_params, build_replayed_failure_error_params,
    build_settled_post_effect_member_error_params,
};
use crate::port::{
    DeliveryStageAbsentStatusOverrides, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
    build_delivery_stage_absent_status,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileError, DeliveryStageReconcileEscalation,
    DeliveryStageReconcileOutcome,
};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    DummyDeliveryMemberError, LAPSE_ADVANCE_MILLIS, LEASE_DURATION_MILLIS, ScriptedDeliveryPort,
    StoreFixture, nonzero_ts, poll_ready,
};

// Covers: XA-03@v4, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-TRANSIENT-OR-CONFLICT-ERROR@v3
// Contract: Admitted key-only rerun emitting PreEffectFailure (including LiveLeaseConflict) preserves DeliveryStageError unchanged inside DeliveryStageRerun.
// Arrange: lapsed ReconcileLapsedLease Mint lease with recorded deduplication identity, Absent snapshot, and scripted invoke returning LiveLeaseConflict.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to exact Err(DeliveryStageRerun) carrying LiveLeaseConflict and reclaimed fencing token.
#[test]
fn rerun_pre_effect_or_conflict_error_propagates() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store.acquire_lease(stage_key, expected_form, Vec::new(), true);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    {
        let mut guard = port_state.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Err(DeliveryStageError::from_live_lease_conflict(
                build_live_lease_conflict_error_params(LiveLeaseConflictErrorParamsOverrides {
                    unconsumed_inputs: Some(None),
                    ..Default::default()
                }),
            )));
    }
    let forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        finality: Some(build_delivery_stage_finality_declaration(
            DeliveryStageFinalityDeclarationOverrides {
                crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let token2 = FencingToken::initial().advance().expect("token 2");
    let expected_err = DeliveryStageReconcileError::DeliveryStageRerun {
        operation_kind: DeliveryStageOperationKind::Mint,
        active_fencing_token: token2,
        source: Box::new(DeliveryStageError::from_live_lease_conflict(
            build_live_lease_conflict_error_params(LiveLeaseConflictErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            }),
        )),
    };

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    assert_eq!(result.expect_err("rerun conflict"), expected_err);
} // rerun_pre_effect_or_conflict_error_propagates

// Covers: XA-03@v4, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-DEFINITIVE-VALUE-OR-REPLAYED-REFUSAL-SETTLED@v3
// Contract: Key-only rerun returning ReplayedFailure (with observed_at >= issued_at) or non-ReplayedFailure ValueRefusal settles strictly data-only ObservedServiceSettlement under the reclaimed fencing token.
// Arrange: two lapsed leases: (1) rerun returns ReplayedFailure(CounterpartyStateOccupied); (2) rerun returns ValueRefusal member error.
// Act: invoke reconcile_delivery_stage on both.
// Assert: (1) settles CounterpartyStateOccupied; (2) settles synthesized NoEffectObserved at absent.observed_at_unix_millis.
#[test]
fn rerun_replayed_failure_and_value_refusal_settle_observed_refusal() {
    // Arrange (case 1: ReplayedFailure)
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());

    let store1 = StoreFixture::new();
    let _ = store1.acquire_lease(stage_key, expected_form.clone(), Vec::new(), true);
    let now1 = store1.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port1, port_state1) = ScriptedDeliveryPort::new();
    let mut delivery_members1: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members1.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port1));
    let deps1 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members1),
        idempotency_store: Some(store1.store_deps.clone()),
    });
    let obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_at_unix_millis: Some(now1),
            observed_fact_bytes: Some(b"occupied".to_vec()),
        });
    let replayed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            settled_at_unix_millis: Some(now1),
            observation: Some(obs.clone()),
            ..Default::default()
        });
    {
        let mut guard = port_state1.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    observed_at_unix_millis: Some(nonzero_ts(now1)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Err(DeliveryStageError::from_replayed_failure(
                build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
                    disposition: Some(ReplayedFailureDisposition::SettledPostEffectFailure),
                    outcome: Some(replayed_outcome),
                    ..Default::default()
                }),
            )));
    }
    let forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        finality: Some(build_delivery_stage_finality_declaration(
            DeliveryStageFinalityDeclarationOverrides {
                finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                crash_repetition: Some(
                    DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                ),
                refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
                declares_idempotent_finalizer: Some(true),
                declares_idempotent_compensation: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params1 = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms.clone()),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload1 = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now1),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });

    // Act (case 1)
    let res1 = poll_ready(reconcile_delivery_stage(&deps1, params1, payload1));

    // Assert (case 1)
    let DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) =
        res1.expect("replayed failure settled")
    else {
        panic!("expected SettledObservedRefusal");
    };
    assert_eq!(settled.observation, obs);

    // Arrange (case 2: ValueRefusal)
    let store2 = StoreFixture::new();
    let _ = store2.acquire_lease(stage_key, expected_form, Vec::new(), true);
    let now2 = store2.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port2, port_state2) = ScriptedDeliveryPort::new();
    let mut delivery_members2: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members2.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port2));
    let deps2 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members2),
        idempotency_store: Some(store2.store_deps.clone()),
    });
    {
        let mut guard = port_state2.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    observed_at_unix_millis: Some(nonzero_ts(now2)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Err(build_delivery_stage_member_error(
                Box::new(DummyDeliveryMemberError {
                    sentinel: "VALUE_REFUSAL_RERUN",
                }),
                PreEffectMemberErrorParamsOverrides {
                    disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
                    unconsumed_inputs: Some(None),
                    ..Default::default()
                },
            )));
    }
    let params2 = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload2 = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now2),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });

    // Act (case 2)
    let res2 = poll_ready(reconcile_delivery_stage(&deps2, params2, payload2));

    // Assert (case 2)
    let DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) =
        res2.expect("value refusal settled")
    else {
        panic!("expected SettledObservedRefusal");
    };
    assert_eq!(
        settled.observation.fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(settled.observation.observed_at_unix_millis(), now2);
} // rerun_replayed_failure_and_value_refusal_settle_observed_refusal

// Covers: XA-03@v4, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-AMBIGUOUS-ESCALATED@v4
// Contract: Non-ReplayedFailure AmbiguousInFlightFailure from key-only rerun leaves the reclaimed lease fenced and escalates as DeliveryStageEscalationReason::AmbiguousRerunOutcome.
// Arrange: lapsed IdempotentUnderStageKey Mint lease with recorded deduplication identity, Absent snapshot, and scripted invoke returning AmbiguousInFlightFailure.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to exact Ok(EscalationRequired) carrying reclaimed FencingToken(2), recorded input fingerprint, reason AmbiguousRerunOutcome, and observed_tier None.
#[test]
fn rerun_ambiguous_in_flight_error_escalates_ambiguous_rerun_outcome() {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        finality: Some(build_delivery_stage_finality_declaration(
            DeliveryStageFinalityDeclarationOverrides {
                finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                crash_repetition: Some(
                    DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                ),
                refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
                declares_idempotent_finalizer: Some(true),
                declares_idempotent_compensation: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let store = StoreFixture::new();
    let (_, fp, _) = store.acquire_lease(stage_key, expected_form, Vec::new(), true);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    {
        let mut guard = port_state.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                }),
            )));
        guard.invoke_responses.push_back(Err(
            DeliveryStageError::from_ambiguous_in_flight_member_source(
                build_ambiguous_in_flight_member_error_params(
                    Box::new(DummyDeliveryMemberError { sentinel: "AMBIG" }),
                    AmbiguousInFlightMemberErrorParamsOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::Mint),
                        ..Default::default()
                    },
                ),
            ),
        ));
    }
    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let token2 = FencingToken::initial().advance().expect("token 2");

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Ok(DeliveryStageReconcileOutcome::EscalationRequired(Box::new(
            DeliveryStageReconcileEscalation {
                stage_key,
                operation_kind: DeliveryStageOperationKind::Mint,
                active_fencing_token: token2,
                previous_lapsed_token: FencingToken::initial(),
                lease_expires_at_unix_millis: now + LEASE_DURATION_MILLIS,
                input_fingerprint: fp.composite_fingerprint(),
                reason: DeliveryStageEscalationReason::AmbiguousRerunOutcome,
                observed_tier: None,
            }
        )))
    );
} // rerun_ambiguous_in_flight_error_escalates_ambiguous_rerun_outcome

// Covers: XA-03@v4, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-SETTLED-POST-EFFECT-ESCALATED@v4
// Contract: Non-ReplayedFailure SettledPostEffectFailure from key-only rerun leaves the reclaimed lease fenced and escalates distinctly as DeliveryStageEscalationReason::SettledPostEffectRerunFailure.
// Arrange: lapsed IdempotentUnderStageKey Mint lease with recorded deduplication identity, Absent snapshot, and scripted invoke returning SettledPostEffectFailure.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to exact Ok(EscalationRequired) carrying reclaimed FencingToken(2), recorded input fingerprint, reason SettledPostEffectRerunFailure, and observed_tier None.
#[test]
fn rerun_settled_post_effect_error_escalates_settled_post_effect_rerun_failure() {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        finality: Some(build_delivery_stage_finality_declaration(
            DeliveryStageFinalityDeclarationOverrides {
                finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                crash_repetition: Some(
                    DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                ),
                refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
                declares_idempotent_finalizer: Some(true),
                declares_idempotent_compensation: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let store = StoreFixture::new();
    let (_, fp, _) = store.acquire_lease(stage_key, expected_form, Vec::new(), true);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    {
        let mut guard = port_state.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::Mint),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                }),
            )));
        guard.invoke_responses.push_back(Err(
            DeliveryStageError::from_settled_post_effect_member_source(
                build_settled_post_effect_member_error_params(
                    Box::new(DummyDeliveryMemberError {
                        sentinel: "POST_EFF",
                    }),
                    SettledPostEffectMemberErrorParamsOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::Mint),
                        ..Default::default()
                    },
                ),
            ),
        ));
    }
    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let token2 = FencingToken::initial().advance().expect("token 2");

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Ok(DeliveryStageReconcileOutcome::EscalationRequired(Box::new(
            DeliveryStageReconcileEscalation {
                stage_key,
                operation_kind: DeliveryStageOperationKind::Mint,
                active_fencing_token: token2,
                previous_lapsed_token: FencingToken::initial(),
                lease_expires_at_unix_millis: now + LEASE_DURATION_MILLIS,
                input_fingerprint: fp.composite_fingerprint(),
                reason: DeliveryStageEscalationReason::SettledPostEffectRerunFailure,
                observed_tier: None,
            }
        )))
    );
} // rerun_settled_post_effect_error_escalates_settled_post_effect_rerun_failure
