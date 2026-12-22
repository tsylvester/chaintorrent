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
    DeliveryStageEscalationReason, DeliveryStageReconcileError, DeliveryStageReconcileOutcome,
};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    DummyDeliveryMemberError, LAPSE_ADVANCE_MILLIS, ScriptedDeliveryPort, StoreFixture, nonzero_ts,
    poll_ready, with_captured_telemetry,
};

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-RERUN-TRANSIENT-OR-CONFLICT-ERROR
// Contract: Admitted key-only rerun emitting PreEffectFailure (including LiveLeaseConflict) preserves DeliveryStageError unchanged inside DeliveryStageRerun and emits reconcile.admit_crash_repetition_rerun telemetry.
// Arrange: lapsed ReconcileLapsedLease Mint lease with recorded deduplication identity, Absent snapshot, and scripted invoke returning LiveLeaseConflict.
// Act: invoke reconcile_delivery_stage inside captured telemetry.
// Assert: resolves to exact Err(DeliveryStageRerun) carrying LiveLeaseConflict and reclaimed fencing token, and emits reconcile.admit_crash_repetition_rerun event.
#[test]
fn rerun_pre_effect_or_conflict_error_propagates_and_emits_rerun_event() {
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
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    assert_eq!(result.expect_err("rerun conflict"), expected_err);
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("governed_setting").map(String::as_str)
            == Some("reconcile.admit_crash_repetition_rerun")
    }));
} // rerun_pre_effect_or_conflict_error_propagates_and_emits_rerun_event

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-RERUN-DEFINITIVE-VALUE-OR-REPLAYED-REFUSAL-SETTLED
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

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED
// Contract: Non-ReplayedFailure AmbiguousInFlightFailure or SettledPostEffectFailure from key-only rerun escalates as AmbiguousRerunOutcome.
// Arrange: two lapsed leases where rerun returns AmbiguousInFlightFailure and SettledPostEffectFailure respectively.
// Act: invoke reconcile_delivery_stage on both.
// Assert: both resolve to EscalationRequired(AmbiguousRerunOutcome) with observed_tier = None.
#[test]
fn rerun_ambiguous_or_post_effect_errors_escalate() {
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

    let err_cases = [
        (
            "BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED: ambiguous_in_flight",
            DeliveryStageError::from_ambiguous_in_flight_member_source(
                build_ambiguous_in_flight_member_error_params(
                    Box::new(DummyDeliveryMemberError { sentinel: "AMBIG" }),
                    AmbiguousInFlightMemberErrorParamsOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::Mint),
                        ..Default::default()
                    },
                ),
            ),
        ),
        (
            "BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED: settled_post_effect",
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
        ),
    ];

    // Act & Assert
    for (case_name, delivery_err) in err_cases {
        let store = StoreFixture::new();
        let _ = store.acquire_lease(stage_key, expected_form.clone(), Vec::new(), true);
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
            guard.invoke_responses.push_back(Err(delivery_err));
        }
        let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(forms.clone()),
            admit_crash_repetition_rerun: Some(true),
            ..Default::default()
        });
        let payload =
            build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
                execution_context: Some(build_idempotency_call_execution_context(
                    IdempotencyCallExecutionContextOverrides {
                        call_started_at_unix_millis: Some(now),
                        ..Default::default()
                    },
                )),
                idempotency_key: Some(stage_key),
                ..Default::default()
            });
        let DeliveryStageReconcileOutcome::EscalationRequired(esc) =
            poll_ready(reconcile_delivery_stage(&deps, params, payload)).unwrap_or_else(|err| {
                panic!("{case_name}: expected EscalationRequired, got {err:?}")
            })
        else {
            panic!("{case_name}: expected EscalationRequired");
        };
        assert_eq!(
            esc.reason,
            DeliveryStageEscalationReason::AmbiguousRerunOutcome,
            "{case_name}: reason"
        );
        assert_eq!(esc.observed_tier, None, "{case_name}: observed_tier");
    }
} // rerun_ambiguous_or_post_effect_errors_escalate
