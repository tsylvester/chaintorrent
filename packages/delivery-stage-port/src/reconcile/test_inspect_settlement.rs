//! Unit tests covering post-reclamation `inspect_settlement` errors, conformance checks, tier-below-minimum renewal, single-use escalation, and non-conformant settled snapshots for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_execution_stage_idempotency_key, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormOverrides,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::{
    DeliveryStageOutputFormsOverrides, DeliveryStageOutputSlotForm,
    build_delivery_stage_output_forms,
};
use crate::declaration::{
    ClaimLineageFormOverrides, ClaimLineageMode, DeliveryStageFormDescriptor,
    DeliveryStageIdentifier, DeliveryStageOperationKind, DeliveryStageOutputSlot,
    build_claim_lineage_form,
};
use crate::error::{PreEffectMemberErrorParamsOverrides, build_delivery_stage_member_error};
use crate::port::{
    DeliveryStagePendingStatusOverrides, DeliveryStageSettledSnapshotOverrides,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort, build_delivery_stage_pending_status,
    build_delivery_stage_settled_snapshot,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileError, DeliveryStageReconcileOutcome,
    DeliveryStageReconcilePortDefect,
};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    DummyDeliveryMemberError, INITIAL_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, LEASE_DURATION_MILLIS,
    ScriptedDeliveryPort, StoreFixture, nonzero_ts, poll_ready, with_captured_telemetry,
};

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-INSPECTION-ERROR
// Contract: Inspection failure after lapsed-lease reclamation preserves DeliveryStageError verbatim (with downcastable opaque member source) without settling store custody, and emits lapsed-lease plus error telemetry.
// Arrange: lapsed lease in store and scripted delivery port whose inspect_settlement returns a PreEffectFailure member error with sentinel.
// Act: invoke reconcile_delivery_stage inside captured telemetry.
// Assert: resolves to Err(DeliveryStageInspection) carrying reclaimed FencingToken(2), downcasts DummyDeliveryMemberError, omits sentinel from Display/Debug/events, and emits timing_policy.lease_duration_millis event.
#[test]
fn inspection_error_preserves_delivery_error_and_emits_lapsed_lease_event() {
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
    let sentinel = "INSPECT_MEMBER_SENTINEL_5C21";
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Err(build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError { sentinel }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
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
        ..Default::default()
    });
    let expected_reclaimed = FencingToken::initial().advance().expect("token 2");
    let expected_err = DeliveryStageReconcileError::DeliveryStageInspection {
        operation_kind: DeliveryStageOperationKind::Mint,
        active_fencing_token: expected_reclaimed,
        source: Box::new(build_delivery_stage_member_error(
            Box::new(DummyDeliveryMemberError { sentinel }),
            PreEffectMemberErrorParamsOverrides {
                unconsumed_inputs: Some(None),
                ..Default::default()
            },
        )),
    };

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let err = result.expect_err("inspection error");
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_delivery_member_source::<DummyDeliveryMemberError>(),
        Some(&DummyDeliveryMemberError { sentinel })
    );
    assert!(!format!("{err}").contains(sentinel));
    assert!(!format!("{err:?}").contains(sentinel));
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("governed_setting").map(String::as_str)
            == Some("timing_policy.lease_duration_millis")
    }));
    assert!(
        data.events
            .iter()
            .all(|ev| ev.values().all(|v| !v.contains(sentinel)))
    );
} // inspection_error_preserves_delivery_error_and_emits_lapsed_lease_event

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-SNAPSHOT-OPERATION-OR-TIMESTAMP-DEFECT
// Contract: Snapshot operation mismatch or observation timestamp strictly preceding idempotency_key.issued_at_unix_millis fails closed with NonConformantPortOutput ahead of renewal or settlement.
// Arrange: lapsed lease in store plus two scripted snapshots: (1) ResaleTransfer operation on Mint reconciliation; (2) Pending snapshot with observed_at_unix_millis < issued_at_unix_millis.
// Act: invoke reconcile_delivery_stage for each defective snapshot.
// Assert: returns SnapshotOperationMismatch and SettlementTimestampPrecedesKeyIssue with reclaimed fencing token.
#[test]
fn snapshot_operation_mismatch_and_pre_issue_timestamp_fail_closed() {
    // Arrange (case 1: operation mismatch)
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store.acquire_lease(stage_key, expected_form, Vec::new(), false);

    let now1 = store.advance_clock(LAPSE_ADVANCE_MILLIS);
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
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                observed_at_unix_millis: Some(nonzero_ts(now1)),
                ..Default::default()
            }),
        )));
    let params = build_delivery_stage_reconcile_params(Default::default());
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
    let token2 = FencingToken::initial().advance().expect("token 2");

    // Act (case 1)
    let res1 = poll_ready(reconcile_delivery_stage(&deps, params.clone(), payload1));

    // Assert (case 1)
    assert_eq!(
        res1,
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SnapshotOperationMismatch,
            active_fencing_token: token2,
        })
    );

    // Arrange (case 2: timestamp precedes key issue)
    let now2 = store.advance_clock(LAPSE_ADVANCE_MILLIS);
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Pending(
            build_delivery_stage_pending_status(DeliveryStagePendingStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_at_unix_millis: Some(nonzero_ts(INITIAL_UNIX_MILLIS - 1)),
                ..Default::default()
            }),
        )));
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
    let token3 = token2.advance().expect("token 3");

    // Act (case 2)
    let res2 = poll_ready(reconcile_delivery_stage(&deps, params, payload2));

    // Assert (case 2)
    assert_eq!(
        res2,
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
            active_fencing_token: token3,
        })
    );
} // snapshot_operation_mismatch_and_pre_issue_timestamp_fail_closed

// Covers: XA-03, CD-01, CD-02, CD-04, CD-05, BRANCH-RECONCILE-SETTLED-BELOW-MINIMUM-TIER-RENEWED
// Contract: Settled snapshot whose observed_tier falls below minimum_settlement_tier (e.g. Soft < Hard on priced Mint) renews the reclaimed fencing lease and returns StillPending.
// Arrange: lapsed priced Mint lease (minimum_settlement_tier = Hard) and Settled snapshot reporting observed_tier = Soft.
// Act: invoke reconcile_delivery_stage inside captured telemetry.
// Assert: resolves to StillPending with Soft tier and extended lease expiry, and emits timing_policy.lease_duration_millis renewal telemetry.
#[test]
fn settled_snapshot_below_minimum_tier_renews_lease_and_returns_still_pending() {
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
        .push_back(Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(
            build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_tier: Some(SettlementTierIdentifier::Soft),
                observed_at_unix_millis: Some(nonzero_ts(now)),
                outcome_envelope: Some(build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides {
                        settled_at_unix_millis: Some(now),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        ))));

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
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let token2 = FencingToken::initial().advance().expect("token 2");
    let DeliveryStageReconcileOutcome::StillPending(pending) =
        result.expect("still pending below minimum tier")
    else {
        panic!("expected StillPending");
    };
    assert_eq!(pending.stage_key, stage_key);
    assert_eq!(pending.operation_kind, DeliveryStageOperationKind::Mint);
    assert_eq!(pending.active_fencing_token, token2);
    assert_eq!(pending.previous_lapsed_token, FencingToken::initial());
    assert_eq!(pending.observed_tier, Some(SettlementTierIdentifier::Soft));
    assert_eq!(pending.observed_at_unix_millis, nonzero_ts(now));
    assert_eq!(
        pending.lease_expires_at_unix_millis,
        now + LEASE_DURATION_MILLIS
    );
    let data = telemetry.lock().expect("telemetry");
    let lease_events = data
        .events
        .iter()
        .filter(|ev| {
            ev.get("governed_setting").map(String::as_str)
                == Some("timing_policy.lease_duration_millis")
        })
        .count();
    assert!(
        lease_events >= 2,
        "expected both reclaim and renew lease events"
    );
} // settled_snapshot_below_minimum_tier_renews_lease_and_returns_still_pending

// Covers: XA-03, CD-06, BRANCH-RECONCILE-SETTLED-SINGLE-USE-CUSTODY-UNAVAILABLE
// Contract: Read-only Settled snapshot on primary-scope ClaimLineage(IssuanceSecretHandover) refuses to fabricate a live move-only single-use output and returns EscalationRequired(SingleUseOutputCustodyUnavailable).
// Arrange: lapsed ClaimLineage(IssuanceSecretHandover) lease with single-use claim-once expected_outcome_form and a Settled OutputProducts snapshot.
// Act: invoke reconcile_delivery_stage inside captured telemetry.
// Assert: resolves to EscalationRequired with reason SingleUseOutputCustodyUnavailable and observed_tier Hard, emitting escalation telemetry.
#[test]
fn settled_snapshot_on_handover_escalates_single_use_custody_unavailable() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::C12MpCat5Asset,
                            ),
                        )),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });
    let (_, fp, _) = store.acquire_lease(stage_key, expected_form.clone(), Vec::new(), false);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let handover_claim = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let handover_forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover_claim)),
        operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
        verified_verifier_form: Some(None),
        output_slots: Some(BTreeMap::from([(
            DeliveryStageOutputSlot::HandedOverIssuanceSecret,
            DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
                form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                single_use_scope: boundary_wrappers::single_use_wrapper::SingleUseScope::AssetScope,
            },
        )])),
        ..Default::default()
    });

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
        .push_back(Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(
            build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
                operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                observed_tier: Some(SettlementTierIdentifier::Hard),
                observed_at_unix_millis: Some(nonzero_ts(now)),
                outcome_envelope: Some(build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides {
                        settled_at_unix_millis: Some(now),
                        payload: Some(SettlementOutcomePayload::OutputProducts {
                            slots: vec![build_settled_output_slot(
                                SettledOutputSlotConstructorParamsOverrides {
                                    custody_mode: Some(
                                        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                    ),
                                    ..Default::default()
                                },
                            )],
                        }),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        ))));

    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(handover_forms),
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
        expected_outcome_form: Some(expected_form),
        ..Default::default()
    });

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    let token2 = FencingToken::initial().advance().expect("token 2");
    let DeliveryStageReconcileOutcome::EscalationRequired(esc) =
        result.expect("escalation required")
    else {
        panic!("expected EscalationRequired");
    };
    assert_eq!(esc.stage_key, stage_key);
    assert_eq!(esc.operation_kind, DeliveryStageOperationKind::ClaimLineage);
    assert_eq!(esc.active_fencing_token, token2);
    assert_eq!(esc.previous_lapsed_token, FencingToken::initial());
    assert_eq!(esc.input_fingerprint, fp.composite_fingerprint());
    assert_eq!(
        esc.reason,
        DeliveryStageEscalationReason::SingleUseOutputCustodyUnavailable
    );
    assert_eq!(esc.observed_tier, Some(SettlementTierIdentifier::Hard));
    let data = telemetry.lock().expect("telemetry");
    assert!(data.events.iter().any(|ev| {
        ev.get("reconcile_outcome_kind").map(String::as_str) == Some("escalation_required")
            && ev.get("escalation_reason").map(String::as_str)
                == Some("single_use_output_custody_unavailable")
    }));
} // settled_snapshot_on_handover_escalates_single_use_custody_unavailable

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-SETTLED-SNAPSHOT-NON-CONFORMANT
// Contract: Settled snapshot carrying an ObservedSettlement envelope fails with SettledSnapshotCarriesObservedRefusal, and a Settled OutputProducts envelope disagreeing with expected_outcome_form fails with OutcomeEnvelopeDisagreesWithForm.
// Arrange: lapsed lease plus two defective Settled snapshots: (1) ObservedSettlement envelope; (2) 2-slot OutputProducts envelope against 1-slot expected_outcome_form.
// Act: invoke reconcile_delivery_stage for each defective snapshot.
// Assert: returns exact NonConformantPortOutput defects ahead of SettleStageOutcome.
#[test]
fn settled_snapshot_non_conformant_envelopes_fail_closed() {
    // Arrange (case 1: ObservedSettlement inside Settled snapshot)
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store.acquire_lease(stage_key, expected_form, Vec::new(), false);

    let now1 = store.advance_clock(LAPSE_ADVANCE_MILLIS);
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
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(now1),
            observed_fact_bytes: Some(Vec::new()),
        });
    let obs_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(now1),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(obs)),
            ..Default::default()
        });
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(
            build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_tier: Some(SettlementTierIdentifier::Hard),
                observed_at_unix_millis: Some(nonzero_ts(now1)),
                outcome_envelope: Some(obs_env),
                ..Default::default()
            }),
        ))));
    let params = build_delivery_stage_reconcile_params(Default::default());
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
    let token2 = FencingToken::initial().advance().expect("token 2");

    // Act (case 1)
    let res1 = poll_ready(reconcile_delivery_stage(&deps, params.clone(), payload1));

    // Assert (case 1)
    assert_eq!(
        res1,
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SettledSnapshotCarriesObservedRefusal,
            active_fencing_token: token2,
        })
    );

    // Arrange (case 2: OutputProducts envelope with 2 slots vs 1-slot expected_outcome_form)
    let now2 = store.advance_clock(LAPSE_ADVANCE_MILLIS);
    let two_slot_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(now2),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![
                    build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        ..Default::default()
                    }),
                    build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(1),
                        ..Default::default()
                    }),
                ],
            }),
            ..Default::default()
        });
    port_state
        .lock()
        .expect("port state")
        .inspect_responses
        .push_back(Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(
            build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides {
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                observed_tier: Some(SettlementTierIdentifier::Hard),
                observed_at_unix_millis: Some(nonzero_ts(now2)),
                outcome_envelope: Some(two_slot_env),
                ..Default::default()
            }),
        ))));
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
    let token3 = token2.advance().expect("token 3");

    // Act (case 2)
    let res2 = poll_ready(reconcile_delivery_stage(&deps, params, payload2));

    // Assert (case 2)
    assert_eq!(
        res2,
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
            active_fencing_token: token3,
        })
    );
} // settled_snapshot_non_conformant_envelopes_fail_closed
