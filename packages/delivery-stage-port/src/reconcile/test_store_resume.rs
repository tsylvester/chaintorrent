//! Unit tests covering `ResumeStageByKey` short-circuits, store resume error propagation, and async cancel safety for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps,
    IdempotencyStoreRegisteredMember, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_idempotency_outcome_record_form,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    build_idempotency_store_error,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
};

use crate::declaration::{DeliveryStageIdentifier, DeliveryStageOperationKind};
use crate::port::IDeliveryStagePort;
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{
    DeliveryStageReconcileError, DeliveryStageReconcileOutcome, DeliveryStageReconcileOutcomeKind,
    ReconciledAbsentRecord, ReconciledLiveLease,
};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcilePayloadOverrides,
    build_delivery_stage_reconcile_deps, build_delivery_stage_reconcile_params,
    build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    DummyStoreMemberError, INITIAL_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, LEASE_DURATION_MILLIS,
    ScriptedDeliveryPort, StoreFixture, poll_ready, with_captured_telemetry,
};

struct FailingMemberStorePort {
    sentinel: &'static str,
}

impl IIdempotencyStorePort for FailingMemberStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let sentinel = self.sentinel;
        let op = payload.input_form.operation_kind();
        Box::pin(std::future::ready(Err(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                operation_kind: Some(op),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    DummyStoreMemberError { sentinel },
                ))),
                ..Default::default()
            },
        ))))
    }
}

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-ALREADY-SETTLED-OUTPUTS
// Contract: Already settled OutputProducts record short-circuits without calling IDeliveryStagePort and emits already_settled_outputs outcome telemetry.
// Arrange: store fixture holding a settled OutputProducts stage record under stage_key.
// Act: invoke reconcile_delivery_stage inside captured tracing subscriber.
// Assert: resolves to AlreadySettledOutputs matching stage_key and Mint with zero delivery port calls and emits reconcile_outcome_kind = "already_settled_outputs".
#[test]
fn resume_short_circuits_on_already_settled_outputs() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let (token, fp, dedup) =
        store.acquire_lease(stage_key, expected_form.clone(), Vec::new(), false);
    let settled_at = store.advance_clock(500);
    store.settle_output_products(
        stage_key,
        token,
        fp.composite_fingerprint(),
        dedup,
        expected_form,
        settled_at,
    );

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(settled_at),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let outcome = result.expect("already settled outputs");
    assert_eq!(
        outcome.kind(),
        DeliveryStageReconcileOutcomeKind::AlreadySettledOutputs
    );
    let DeliveryStageReconcileOutcome::AlreadySettledOutputs(replay) = outcome else {
        panic!("expected AlreadySettledOutputs");
    };
    assert_eq!(replay.stage_key, stage_key);
    assert_eq!(replay.operation_kind, DeliveryStageOperationKind::Mint);
    assert_eq!(replay.settled_replay.outcome_record.fencing_token(), token);
    assert!(
        port_state
            .lock()
            .expect("port state")
            .inspect_calls
            .is_empty()
    );
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("reconcile_outcome_kind").map(String::as_str) == Some("already_settled_outputs")
    }));
} // resume_short_circuits_on_already_settled_outputs

// Covers: XA-03, BRANCH-RECONCILE-ALREADY-SETTLED-OBSERVED-REFUSAL
// Contract: Already settled ObservedServiceSettlement record returns AlreadySettledObservedRefusal carrying strictly data-only ObservedSettlementOutcomeRecord without calling IDeliveryStagePort.
// Arrange: store fixture holding a settled DeadlineElapsedUnfulfilled observed refusal record.
// Act: invoke reconcile_delivery_stage inside captured tracing subscriber.
// Assert: resolves to AlreadySettledObservedRefusal preserving DeadlineElapsedUnfulfilled with zero delivery port calls and emits observed_fact_kind telemetry.
#[test]
fn resume_short_circuits_on_already_settled_observed_refusal() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let (token, fp, dedup) = store.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let settled_at = store.advance_clock(500);
    store.settle_observed_refusal(
        stage_key,
        token,
        fp.composite_fingerprint(),
        dedup,
        ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
        settled_at,
    );

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(settled_at),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        ..Default::default()
    });

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let outcome = result.expect("already settled observed refusal");
    assert_eq!(
        outcome.kind(),
        DeliveryStageReconcileOutcomeKind::AlreadySettledObservedRefusal
    );
    let DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(replay) = outcome else {
        panic!("expected AlreadySettledObservedRefusal");
    };
    assert_eq!(replay.stage_key, stage_key);
    assert_eq!(replay.operation_kind, DeliveryStageOperationKind::Mint);
    assert_eq!(
        replay.observed_outcome.fact_kind(),
        ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
    );
    assert!(
        port_state
            .lock()
            .expect("port state")
            .inspect_calls
            .is_empty()
    );
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("reconcile_outcome_kind").map(String::as_str)
            == Some("already_settled_observed_refusal")
            && ev.get("observed_fact_kind").map(String::as_str)
                == Some("deadline_elapsed_unfulfilled")
    }));
} // resume_short_circuits_on_already_settled_observed_refusal

// Covers: XA-03, BRANCH-RECONCILE-LIVE-LEASE-HELD
// Contract: LiveLeaseConflict from ResumeStageByKey leaves the active holder's lease undisturbed and returns LiveLeaseHeld without invoking IDeliveryStagePort.
// Arrange: store fixture holding an active unexpired lease for stage_key.
// Act: invoke reconcile_delivery_stage before lease expiry.
// Assert: resolves to LiveLeaseHeld matching the active fencing token and expiry timestamp with zero delivery port calls.
#[test]
fn resume_short_circuits_on_live_lease_held() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let (token, _, _) = store.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let now = store.advance_clock(1_000);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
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

    // Act
    let outcome =
        poll_ready(reconcile_delivery_stage(&deps, params, payload)).expect("live lease held");

    // Assert
    assert_eq!(
        outcome,
        DeliveryStageReconcileOutcome::LiveLeaseHeld(Box::new(ReconciledLiveLease {
            stage_key,
            operation_kind: DeliveryStageOperationKind::Mint,
            active_fencing_token: token,
            lease_expires_at_unix_millis: INITIAL_UNIX_MILLIS + LEASE_DURATION_MILLIS,
        }))
    );
    assert!(
        port_state
            .lock()
            .expect("port state")
            .inspect_calls
            .is_empty()
    );
} // resume_short_circuits_on_live_lease_held

// Covers: XA-03, BRANCH-RECONCILE-RECORD-ABSENT-IN-STORE
// Contract: RecordNotFound from ResumeStageByKey returns RecordAbsentInStore without calling IDeliveryStagePort.
// Arrange: clean store fixture with zero persisted stage records.
// Act: invoke reconcile_delivery_stage for an unrecorded stage_key.
// Assert: resolves to RecordAbsentInStore matching stage_key and Mint with zero delivery port calls.
#[test]
fn resume_short_circuits_on_record_absent_in_store() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        idempotency_key: Some(stage_key),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(reconcile_delivery_stage(&deps, params, payload))
        .expect("record absent in store");

    // Assert
    assert_eq!(
        outcome,
        DeliveryStageReconcileOutcome::RecordAbsentInStore(ReconciledAbsentRecord {
            stage_key,
            operation_kind: DeliveryStageOperationKind::Mint,
        })
    );
    assert!(
        port_state
            .lock()
            .expect("port state")
            .inspect_calls
            .is_empty()
    );
} // resume_short_circuits_on_record_absent_in_store

// Covers: XA-03, BRANCH-RECONCILE-STORE-RESUME-ERROR
// Contract: Non-absorbed IdempotencyStoreError from ResumeStageByKey propagates unchanged inside DeliveryStageReconcileError::IdempotencyStore preserving disposition, refusal detail, and downcastable opaque member source without leaking member text into Display/Debug or tracing.
// Arrange: (1) custom store port failing with DummyStoreMemberError sentinel; (2) substitute store transitioned to PreCustodyUnavailable.
// Act: invoke reconcile_delivery_stage against both failing stores.
// Assert: resolves to exact expected DeliveryStageReconcileError::IdempotencyStore on both cases, downcasts DummyStoreMemberError on (1) and StorageBackendOffline on (2), and never leaks sentinel into Display/Debug/events.
#[test]
fn resume_propagates_store_errors_preserving_opaque_member_source() {
    // Arrange
    let store = StoreFixture::new();
    let sentinel = "RESUME_OPAQUE_STORE_SECRET_88A1";
    let mut store_members = BTreeMap::new();
    store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store.declaration.clone(),
            port: Arc::new(FailingMemberStorePort { sentinel }),
        },
    );
    let (port, _) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(IdempotencyStoreCallDeps {
            members: store_members,
        }),
    });
    let params = build_delivery_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let expected_err1 = DeliveryStageReconcileError::IdempotencyStore {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    DummyStoreMemberError { sentinel },
                ))),
                ..Default::default()
            },
        )),
    };

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let err = result.expect_err("store resume error");
    assert_eq!(err, expected_err1);
    assert_eq!(
        err.downcast_store_member_source::<DummyStoreMemberError>(),
        Some(&DummyStoreMemberError { sentinel })
    );
    assert!(!format!("{err}").contains(sentinel));
    assert!(!format!("{err:?}").contains(sentinel));
    let data = telemetry.lock().expect("telemetry");
    assert!(
        data.events
            .iter()
            .all(|ev| ev.values().all(|v| !v.contains(sentinel)))
    );

    // Arrange (real substitute PreCustodyUnavailable)
    store.set_state(IdempotencyStoreSubstituteState::PreCustodyUnavailable);
    let (port2, _) = ScriptedDeliveryPort::new();
    let mut delivery_members2: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members2.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port2));
    let deps2 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members2),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params2 = build_delivery_stage_reconcile_params(Default::default());
    let payload2 = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let expected_offline_member = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
    };
    let expected_err2 = DeliveryStageReconcileError::IdempotencyStore {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    expected_offline_member,
                ))),
                ..Default::default()
            },
        )),
    };

    // Act
    let err2 = poll_ready(reconcile_delivery_stage(&deps2, params2, payload2))
        .expect_err("substitute pre-custody unavailable");

    // Assert
    assert_eq!(err2, expected_err2);
    assert_eq!(
        err2.downcast_store_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&expected_offline_member)
    );
} // resume_propagates_store_errors_preserving_opaque_member_source

// Covers: XA-03
// Contract: Polling DeliveryStageReconcileFuture enters the delivery_stage_reconcile span synchronously per poll and drops zero Entered guards across .await, so dropping a pending future cancels cleanly.
// Arrange: lapsed lease in store and scripted delivery port whose inspect_settlement future stays Poll::Pending.
// Act: poll reconcile_delivery_stage once (observing Poll::Pending) inside captured subscriber, then drop the future.
// Assert: Poll::Pending returns with active_entered_spans == 0 both before and after drop.
#[test]
fn pending_reconcile_future_drops_cleanly_with_zero_leaked_span_guards() {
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
        .inspect_pending_forever = true;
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

    // Act
    let (was_pending, telemetry) = with_captured_telemetry(|| {
        let mut fut = reconcile_delivery_stage(&deps, params, payload);
        let mut cx = Context::from_waker(Waker::noop());
        let poll_res = fut.as_mut().poll(&mut cx);
        let pending = matches!(poll_res, Poll::Pending);
        drop(fut);
        pending
    });

    // Assert
    assert!(was_pending);
    assert_eq!(telemetry.lock().expect("telemetry").active_entered_spans, 0);
} // pending_reconcile_future_drops_cleanly_with_zero_leaked_span_guards
