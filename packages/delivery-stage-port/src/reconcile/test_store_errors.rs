//! Unit tests covering post-reclaim `RenewStageLease` and `SettleStageOutcome` store error propagation for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_idempotency_outcome_record_form,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    IdempotencyStoreRefusalDetail, SupersededFencingTokenContextOverrides,
    build_idempotency_store_error, build_superseded_fencing_token_context,
};
use idempotency_store_port::port::{IdempotencyStoreInput, IdempotencyStorePayload};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::port::{
    DeliveryStageAbsentStatusOverrides, DeliveryStagePendingStatusOverrides,
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStageSettlementQuery, DeliveryStageSettlementQueryFuture,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort, build_delivery_stage_absent_status,
    build_delivery_stage_pending_status,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::DeliveryStageReconcileError;
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcilePayloadOverrides,
    build_delivery_stage_reconcile_deps, build_delivery_stage_reconcile_params,
    build_delivery_stage_reconcile_payload,
};
use super::test_harness::{LAPSE_ADVANCE_MILLIS, StoreFixture, nonzero_ts, poll_ready};

struct MidFlightStoreMutatingPort {
    substitute: idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute,
    target_state: IdempotencyStoreSubstituteState,
    snapshot_now: u64,
    return_pending: bool,
}

impl IDeliveryStagePort for MidFlightStoreMutatingPort {
    fn invoke<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        _payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a> {
        panic!("not invoked in store-error test")
    }

    fn inspect_settlement<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a> {
        let _ = self.substitute.transition_service_state(
            idempotency_store_port::port_substitute::TransitionSubstituteStateParams {
                target_state: self.target_state,
            },
            idempotency_store_port::port_substitute::TransitionSubstituteStatePayload,
        );
        let now = self.snapshot_now;
        let op = payload.operation_kind;
        let snap = if self.return_pending {
            DeliveryStageSettlementSnapshot::Pending(build_delivery_stage_pending_status(
                DeliveryStagePendingStatusOverrides {
                    operation_kind: Some(op),
                    observed_tier: Some(Some(SettlementTierIdentifier::Soft)),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                },
            ))
        } else {
            DeliveryStageSettlementSnapshot::Absent(build_delivery_stage_absent_status(
                DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(op),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                },
            ))
        };
        Box::pin(std::future::ready(Ok(snap)))
    }
}

struct SupersedingInspectPort {
    store_deps: idempotency_store_port::call::IdempotencyStoreCallDeps,
    call_params: idempotency_store_port::call::IdempotencyStoreCallParams,
    substitute: idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute,
    expected_form: idempotency_store_port::declaration::IdempotencyOutcomeRecordForm,
    now: u64,
}

impl IDeliveryStagePort for SupersedingInspectPort {
    fn invoke<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        _payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a> {
        panic!("not invoked")
    }

    fn inspect_settlement<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a> {
        let later = self
            .substitute
            .advance_virtual_clock(
                idempotency_store_port::port_substitute::AdvanceSubstituteClockParams {
                    delta_millis: LAPSE_ADVANCE_MILLIS,
                },
                idempotency_store_port::port_substitute::AdvanceSubstituteClockPayload,
            )
            .expect("advance clock")
            .current_unix_millis;
        let resume_slots =
            idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: payload.idempotency_key.scope_kind(),
                custodied_input_slots: Vec::new(),
                expected_outcome_form: self.expected_form.clone(),
            };
        let input_form = resume_slots.to_input_form();
        let _ = poll_ready(idempotency_store_port::call::call_idempotency_store(
            &self.store_deps,
            self.call_params.clone(),
            idempotency_store_port::call::IdempotencyStoreCallPayload {
                execution_context:
                    idempotency_store_port::call::build_idempotency_call_execution_context(
                        idempotency_store_port::call::IdempotencyCallExecutionContextOverrides {
                            call_started_at_unix_millis: Some(later),
                            ..Default::default()
                        },
                    ),
                operation_slots: resume_slots,
                store_payload: IdempotencyStorePayload {
                    input_form,
                    input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                        idempotency_store_port::port::ResumeStageByKeyRequest {
                            stage_key: payload.idempotency_key.into_stage_idempotency_key(),
                            expected_fingerprint: None,
                            expected_outcome_form: Some(self.expected_form.clone()),
                        },
                    )),
                },
            },
        ))
        .expect("concurrent reclaim succeeds");
        Box::pin(std::future::ready(Ok(
            DeliveryStageSettlementSnapshot::Absent(build_delivery_stage_absent_status(
                DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(payload.operation_kind),
                    observed_at_unix_millis: Some(nonzero_ts(self.now)),
                },
            )),
        )))
    }
}

// Covers: XA-03@v3, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-STORE-RENEW-OR-SETTLE-ERROR@v3
// Contract: Store failure on RenewStageLease or SettleStageOutcome (including SupersededFencingToken or unavailable store) propagates verbatim inside DeliveryStageReconcileError::IdempotencyStore naming the exact store operation kind.
// Arrange: (1) mid-flight store transition to PreCustodyUnavailable before RenewStageLease; (2) mid-flight store lease supersession before SettleStageOutcome (yielding SupersededFencingToken).
// Act: invoke reconcile_delivery_stage on both fixtures.
// Assert: (1) equals exact IdempotencyStore(RenewStageLease) error with downcastable StorageBackendOffline member source; (2) equals exact IdempotencyStore(SettleStageOutcome) error carrying SupersededFencingToken(token2 vs token3).
#[test]
fn store_renew_and_settle_errors_propagate_verbatim() {
    // Arrange (case 1: RenewStageLease unavailable)
    let store1 = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let _ = store1.acquire_lease(stage_key, expected_form.clone(), Vec::new(), false);
    let now1 = store1.advance_clock(LAPSE_ADVANCE_MILLIS);
    let mut delivery_members1: BTreeMap<
        crate::declaration::DeliveryStageIdentifier,
        Box<dyn IDeliveryStagePort>,
    > = BTreeMap::new();
    delivery_members1.insert(
        crate::declaration::DeliveryStageIdentifier::SettlementDelivery,
        Box::new(MidFlightStoreMutatingPort {
            substitute: store1.substitute.clone(),
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
            snapshot_now: now1,
            return_pending: true,
        }),
    );
    let deps1 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members1),
        idempotency_store: Some(store1.store_deps.clone()),
    });
    let params1 = build_delivery_stage_reconcile_params(Default::default());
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
    let expected_offline = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
    };
    let expected_err1 = DeliveryStageReconcileError::IdempotencyStore {
        operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
                    expected_offline,
                ))),
                ..Default::default()
            },
        )),
    };

    // Act (case 1)
    let err1 = poll_ready(reconcile_delivery_stage(&deps1, params1, payload1))
        .expect_err("renew stage lease error");

    // Assert (case 1)
    assert_eq!(err1, expected_err1);
    assert_eq!(
        err1.downcast_store_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&expected_offline)
    );

    // Arrange (case 2: SettleStageOutcome superseded fencing token)
    let store2 = StoreFixture::new();
    let _ = store2.acquire_lease(stage_key, expected_form.clone(), Vec::new(), false);
    let now2 = store2.advance_clock(LAPSE_ADVANCE_MILLIS);
    let mut delivery_members2: BTreeMap<
        crate::declaration::DeliveryStageIdentifier,
        Box<dyn IDeliveryStagePort>,
    > = BTreeMap::new();
    delivery_members2.insert(
        crate::declaration::DeliveryStageIdentifier::SettlementDelivery,
        Box::new(SupersedingInspectPort {
            store_deps: store2.store_deps.clone(),
            call_params: store2.reconcile_call_params.clone(),
            substitute: store2.substitute.clone(),
            expected_form,
            now: now2,
        }),
    );
    let deps2 = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members2),
        idempotency_store: Some(store2.store_deps.clone()),
    });
    let params2 = build_delivery_stage_reconcile_params(Default::default());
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
    let token2 = FencingToken::initial().advance().expect("token 2");
    let token3 = token2.advance().expect("token 3");
    let expected_err2 = DeliveryStageReconcileError::IdempotencyStore {
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::SupersededFencingToken(Box::new(
                        build_superseded_fencing_token_context(
                            SupersededFencingTokenContextOverrides {
                                namespace: Some(
                                    store2.reconcile_call_params.plan_params.namespace().clone(),
                                ),
                                stage_key: Some(stage_key.into_stage_idempotency_key()),
                                presented_token: Some(token2),
                                current_grant: Some(token3),
                                ..Default::default()
                            },
                        ),
                    )),
                )),
                ..Default::default()
            },
        )),
    };

    // Act (case 2)
    let err2 = poll_ready(reconcile_delivery_stage(&deps2, params2, payload2))
        .expect_err("settle superseded fencing token");

    // Assert (case 2)
    assert_eq!(err2, expected_err2);
} // store_renew_and_settle_errors_propagate_verbatim
