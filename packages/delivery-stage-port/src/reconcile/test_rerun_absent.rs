//! Unit tests covering `Absent` external state policy and escalation on missing deduplication for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, ProtocolProductCustodySlotParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, build_idempotency_outcome_record_form,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use protocol_products::intent_and_voucher_forms::build_signed_intent_product;

use crate::acceptance::{DeliveryStageOutputFormsOverrides, build_delivery_stage_output_forms};
use crate::declaration::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageFinalityMode, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, build_delivery_stage_finality_declaration,
};
use crate::port::{
    DeliveryStageAbsentStatusOverrides, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
    build_delivery_stage_absent_status,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{DeliveryStageEscalationReason, DeliveryStageReconcileOutcome};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    LAPSE_ADVANCE_MILLIS, ScriptedDeliveryPort, StoreFixture, nonzero_ts, poll_ready,
};

// Covers: XA-03@v3, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-ABSENT-SETTLED-NO-EFFECT@v3
// Contract: Absent observation under SingleShotAtomicSettlement OR !admit_crash_repetition_rerun closes the lapsed lease as NoEffectObserved without invoking IDeliveryStagePort::invoke, releasing unconsumed single-use custody by move.
// Arrange: (1) SingleShotAtomicSettlement Mint with admit_crash_repetition_rerun = true and custodied SignedIntent; (2) IdempotentUnderStageKey Mint with admit_crash_repetition_rerun = false.
// Act: invoke reconcile_delivery_stage on both with Absent snapshots.
// Assert: both settle NoEffectObserved with zero invoke calls, and case (1) releases the unconsumed SignedIntentProduct by move.
#[test]
fn absent_observation_settles_no_effect_when_rerun_disallowed_or_single_shot() {
    // Arrange (case 1: SingleShotAtomicSettlement even with admit_crash_repetition_rerun = true)
    let store1 = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let intent = build_signed_intent_product(Default::default());
    let intent_form = intent.form_descriptor();
    let slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 0,
        product: CustodyEligibleProtocolProduct::SignedIntent(intent),
    });
    let expected_recovered = RecoveredSingleUseInputs::from_custody_slots(vec![
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                Default::default(),
            )),
        }),
    ]);
    let _ = store1.acquire_lease(stage_key, expected_form.clone(), vec![slot], false);
    let now1 = store1.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port1, port_state1) = ScriptedDeliveryPort::new();
    let mut delivery_members1: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members1.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port1));
    let deps1 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members1),
        idempotency_store: Some(store1.store_deps.clone()),
    });
    port_state1
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
            build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_at_unix_millis: Some(nonzero_ts(now1)),
            }),
        )));
    let params1 = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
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
        custodied_input_slots: Some(vec![SingleUseCustodySlotForm::SignedIntent(intent_form)]),
        ..Default::default()
    });

    // Act (case 1)
    let res1 = poll_ready(reconcile_delivery_stage(&deps1, params1, payload1));

    // Assert (case 1)
    let DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) = res1.expect("no effect 1")
    else {
        panic!("expected SettledObservedRefusal");
    };
    assert_eq!(
        settled.observation.fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(
        settled.settled_response.released_unconsumed_inputs,
        expected_recovered
    );
    assert!(
        port_state1
            .lock()
            .expect("port state")
            .invoke_calls
            .is_empty()
    );

    // Arrange (case 2: IdempotentUnderStageKey with admit_crash_repetition_rerun = false)
    let store2 = StoreFixture::new();
    let _ = store2.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let now2 = store2.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port2, port_state2) = ScriptedDeliveryPort::new();
    let mut delivery_members2: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members2.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port2));
    let deps2 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members2),
        idempotency_store: Some(store2.store_deps.clone()),
    });
    port_state2
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
            build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_at_unix_millis: Some(nonzero_ts(now2)),
            }),
        )));
    let forms2 = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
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
    let params2 = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(forms2),
        admit_crash_repetition_rerun: Some(false),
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
    let DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) = res2.expect("no effect 2")
    else {
        panic!("expected SettledObservedRefusal");
    };
    assert_eq!(
        settled.observation.fact_kind(),
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert!(
        port_state2
            .lock()
            .expect("port state")
            .invoke_calls
            .is_empty()
    );
} // absent_observation_settles_no_effect_when_rerun_disallowed_or_single_shot

// Covers: XA-03@v3, BRANCH-RECONCILE-ABSENT-MISSING-DEDUPLICATION-ESCALATED@v3
// Contract: Absent observation with admit_crash_repetition_rerun == true under ReconcileLapsedLease and recorded_deduplication == None escalates with MissingDeduplicationIdentity without invoking IDeliveryStagePort::invoke.
// Arrange: lapsed ReconcileLapsedLease Mint lease acquired with with_deduplication = false, and Absent snapshot.
// Act: invoke reconcile_delivery_stage with admit_crash_repetition_rerun = true.
// Assert: resolves to EscalationRequired(MissingDeduplicationIdentity) with zero invoke calls.
#[test]
fn absent_under_reconcile_lapsed_lease_without_dedup_escalates() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let (_, fp, _) = store.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
            build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_at_unix_millis: Some(nonzero_ts(now)),
            }),
        )));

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

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    let DeliveryStageReconcileOutcome::EscalationRequired(esc) = result.expect("escalate dedup")
    else {
        panic!("expected EscalationRequired");
    };
    assert_eq!(
        esc.reason,
        DeliveryStageEscalationReason::MissingDeduplicationIdentity
    );
    assert_eq!(esc.observed_tier, None);
    assert_eq!(esc.input_fingerprint, fp.composite_fingerprint());
    assert!(
        port_state
            .lock()
            .expect("port state")
            .invoke_calls
            .is_empty()
    );
} // absent_under_reconcile_lapsed_lease_without_dedup_escalates
