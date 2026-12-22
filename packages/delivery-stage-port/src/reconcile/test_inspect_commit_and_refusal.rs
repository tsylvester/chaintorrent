//! Unit tests covering durable external settlement commit, pending lease renewal, and observed refusal settlement with single-use custody release for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, ProtocolProductCustodySlotParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, build_idempotency_outcome_record_form,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::build_signed_intent_product;

use crate::declaration::{DeliveryStageIdentifier, DeliveryStageOperationKind};
use crate::port::{
    DeliveryStageObservedRefusalOverrides, DeliveryStagePendingStatusOverrides,
    DeliveryStageSettledSnapshotOverrides, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
    build_delivery_stage_observed_refusal, build_delivery_stage_pending_status,
    build_delivery_stage_settled_snapshot,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{DeliveryStageReconcileOutcome, DeliveryStageReconcileOutcomeKind};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    LAPSE_ADVANCE_MILLIS, LEASE_DURATION_MILLIS, ScriptedDeliveryPort, StoreFixture, nonzero_ts,
    poll_ready, with_captured_telemetry,
};

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-SETTLED-FROM-EXTERNAL-OBSERVATION
// Contract: Conformant Settled snapshot satisfying minimum_settlement_tier and expected_outcome_form commits SettleStageOutcome under the reclaimed fencing token and returns SettledFromExternalObservation.
// Arrange: lapsed Mint lease and conformant Settled-tier Settled snapshot.
// Act: invoke reconcile_delivery_stage inside captured telemetry, then re-invoke reconcile_delivery_stage to verify durable replay.
// Assert: first call resolves to SettledFromExternalObservation with FencingToken(2), emits settled_from_external_observation telemetry, and second call short-circuits to AlreadySettledOutputs.
#[test]
fn settled_from_external_observation_commits_durably_and_replays_settled() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let snap = build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
        operation_kind: Some(DeliveryStageOperationKind::Mint),
        observed_tier: Some(SettlementTierIdentifier::Settled),
        observed_at_unix_millis: Some(nonzero_ts(now)),
        outcome_envelope: Some(build_settlement_outcome_envelope(
            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                settled_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_digest = snap.outcome_digest;
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(snap))));

    let params = build_delivery_stage_reconcile_params(Default::default());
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
    let replay_payload =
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

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        poll_ready(reconcile_delivery_stage(&deps, params.clone(), payload))
    });

    // Assert
    let token2 = FencingToken::initial().advance().expect("token 2");
    let DeliveryStageReconcileOutcome::SettledFromExternalObservation(settled) =
        result.expect("settled from external observation")
    else {
        panic!("expected SettledFromExternalObservation");
    };
    assert_eq!(settled.stage_key, stage_key);
    assert_eq!(settled.operation_kind, DeliveryStageOperationKind::Mint);
    assert_eq!(settled.settled_fencing_token, token2);
    assert_eq!(settled.previous_lapsed_token, FencingToken::initial());
    assert_eq!(settled.observed_tier, SettlementTierIdentifier::Settled);
    assert_eq!(settled.outcome_digest, expected_digest);
    assert_eq!(settled.settled_response.settled_fencing_token, token2);
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("reconcile_outcome_kind").map(String::as_str)
            == Some("settled_from_external_observation")
            && ev.get("observed_tier").map(String::as_str) == Some("settled")
    }));

    let replay = poll_ready(reconcile_delivery_stage(&deps, params, replay_payload))
        .expect("settled replay after external commit");
    assert_eq!(
        replay.kind(),
        DeliveryStageReconcileOutcomeKind::AlreadySettledOutputs
    );
} // settled_from_external_observation_commits_durably_and_replays_settled

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-PENDING-LEASE-RENEWED
// Contract: Pending snapshot renews the reclaimed fencing lease and returns StillPending without re-running or escalating.
// Arrange: lapsed Mint lease and Pending snapshot with observed_tier = None.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to StillPending carrying extended lease expiry and reclaimed token, with zero invoke calls.
#[test]
fn pending_snapshot_renews_lease_and_returns_still_pending() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store.acquire_lease(stage_key, expected_form, Vec::new(), false);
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
        .push_back(Ok(DeliveryStageSettlementSnapshot::Pending(
            build_delivery_stage_pending_status(DeliveryStagePendingStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_tier: Some(None),
                observed_at_unix_millis: Some(nonzero_ts(now)),
            }),
        )));

    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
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
    let token2 = FencingToken::initial().advance().expect("token 2");
    let DeliveryStageReconcileOutcome::StillPending(pending) = result.expect("pending renewed")
    else {
        panic!("expected StillPending");
    };
    assert_eq!(pending.active_fencing_token, token2);
    assert_eq!(pending.observed_tier, None);
    assert_eq!(pending.observed_at_unix_millis, nonzero_ts(now));
    assert_eq!(
        pending.lease_expires_at_unix_millis,
        now + LEASE_DURATION_MILLIS
    );
    assert!(
        port_state
            .lock()
            .expect("port state")
            .invoke_calls
            .is_empty()
    );
} // pending_snapshot_renews_lease_and_returns_still_pending

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-OBSERVED-REFUSAL-SETTLED
// Contract: ObservedRefusal snapshot settles strictly data-only ObservedServiceSettlement under the reclaimed fencing token, releasing unconsumed single-use custody by move on NoEffectObserved.
// Arrange: lapsed Mint lease holding a custodied SignedIntentProduct slot, and ObservedRefusal(NoEffectObserved) snapshot.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to SettledObservedRefusal returning the exact unconsumed SignedIntentProduct once by move inside settled_response.released_unconsumed_inputs.
#[test]
fn observed_refusal_snapshot_settles_and_releases_unconsumed_custody_on_no_effect() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let signed_intent = build_signed_intent_product(Default::default());
    let intent_form = signed_intent.form_descriptor();
    let custody_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(signed_intent),
        });
    let expected_recovered = RecoveredSingleUseInputs::from_custody_slots(vec![
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                Default::default(),
            )),
        }),
    ]);
    let _ = store.acquire_lease(stage_key, expected_form, vec![custody_slot], false);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(now),
            observed_fact_bytes: Some(b"tx-not-mined".to_vec()),
        });
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::ObservedRefusal(
            build_delivery_stage_observed_refusal(DeliveryStageObservedRefusalOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observation: Some(obs.clone()),
            }),
        )));

    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        custodied_input_slots: Some(vec![SingleUseCustodySlotForm::SignedIntent(intent_form)]),
        ..Default::default()
    });

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    let DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) =
        result.expect("observed refusal settled")
    else {
        panic!("expected SettledObservedRefusal");
    };
    assert_eq!(settled.observation, obs);
    assert_eq!(
        settled.settled_response.released_unconsumed_inputs,
        expected_recovered
    );
} // observed_refusal_snapshot_settles_and_releases_unconsumed_custody_on_no_effect
