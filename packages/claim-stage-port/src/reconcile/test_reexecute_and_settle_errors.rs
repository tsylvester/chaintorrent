//! Unit tests for `reconcile_claim_stage` key-only re-execution on `Unrecorded` and fenced `SettleStageOutcome` store error/unexpected-output handling in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseRenewedResponse};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};

use crate::declaration::ClaimStageOperation;
use crate::error::{
    ClaimStagePreEffectDisposition, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStageUnconsumedInputs, StubClaimStageMemberError,
    StubClaimStageMemberErrorParamsOverrides, build_claim_stage_pre_effect_member_error,
    build_stub_claim_stage_member_error,
};
use crate::port::{ClaimStageOutput, ClaimStageSettlementObservation};

use super::encoding::expect_stage_outcome_settled;
use super::interface::{
    ClaimStageReconcileError, ClaimStageReconcileFailureDisposition, ClaimStageReconcileOutcome,
    ClaimStageReconcileOutcomeKind,
};
use super::reconcile_claim_stage;
use super::test_harness::{
    RECONCILE_START_MILLIS, SETTLED_AT_MILLIS, ScriptedClaimPort, ScriptedStorePort,
    block_on_ready, build_operation_fixture, build_reconcile_deps, seed_lapsed_lease,
};
use super::test_harness_fixtures::build_matching_output_for_operation;

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, BRANCH-RECONCILE-UNRECORDED-REEXECUTE-ERROR@v3, BRANCH-RECONCILE-UNRECORDED-REEXECUTE-AND-SETTLE@v3
/// Contract: when observe_settlement returns Unrecorded, reconcile_claim_stage re-executes key-only IClaimStagePort::invoke(ResumeByKey), surfacing ClaimStageError unchanged with whole-error equality, opaque-source downcasting, and single-use recovery on failure and settling verified outputs as ReexecutedOutput on success (including SagaFinalizer zero-custody scopes).
/// Arrange: (1) Unrecorded followed by invoke Err(ClaimStageError), (2) Unrecorded followed by invoke Ok(ClaimStageOutput) on StageExecution ClaimEscrow, and (3) Unrecorded followed by invoke Ok(ClaimStageOutput) on SagaFinalizer AddSidecar.
/// Act: execute reconcile_claim_stage on all three cases.
/// Assert: case (1) matches expected outer ClaimStageReconcileError, downcasts StubClaimStageMemberError, and extracts ClaimEscrow unconsumed inputs; cases (2) and (3) invoke key-only ResumeByKey (is_fresh == false) and return Ok(ReexecutedOutput) settled under token 2.
#[test]
fn reexecutes_unrecorded_stage_by_key_and_settles_or_surfaces_error() {
    // Arrange
    let token2 = FencingToken::initial().advance().expect("token 2");

    let fixture1 = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (_sub1, store1) = seed_lapsed_lease(&fixture1, None, true);
    let stub_member =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("reexec_pre_effect".to_owned()),
            detail_code: Some(502),
        });
    let reexec_err =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(stub_member.clone())),
            ..Default::default()
        });
    let expected_err1 = ClaimStageReconcileError::ClaimStage(Box::new(
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(stub_member.clone())),
            ..Default::default()
        }),
    ));
    let port1 = ScriptedClaimPort::new(
        vec![Ok(ClaimStageSettlementObservation::Unrecorded)],
        vec![Err(reexec_err)],
    );
    let deps1 = build_reconcile_deps(store1, fixture1.declaration, port1.clone());

    let fixture2 = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (_sub2, store2) = seed_lapsed_lease(&fixture2, None, true);
    let out2 = build_matching_output_for_operation(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
        token2,
        SETTLED_AT_MILLIS,
    );
    let port2 = ScriptedClaimPort::new(
        vec![Ok(ClaimStageSettlementObservation::Unrecorded)],
        vec![Ok(out2)],
    );
    let deps2 = build_reconcile_deps(store2, fixture2.declaration, port2.clone());

    let fixture3 = build_operation_fixture(
        ClaimStageOperation::AddSidecar,
        false,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    );
    let (_sub3, store3) = seed_lapsed_lease(&fixture3, None, true);
    let out3 = build_matching_output_for_operation(
        ClaimStageOperation::AddSidecar,
        false,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
        token2,
        SETTLED_AT_MILLIS,
    );
    let port3 = ScriptedClaimPort::new(
        vec![Ok(ClaimStageSettlementObservation::Unrecorded)],
        vec![Ok(out3)],
    );
    let deps3 = build_reconcile_deps(store3, fixture3.declaration, port3.clone());

    // Act
    let err1 = block_on_ready(reconcile_claim_stage(
        &deps1,
        fixture1.params,
        fixture1.payload.clone(),
    ))
    .expect_err("re-execute error must surface");
    let ok2 = block_on_ready(reconcile_claim_stage(
        &deps2,
        fixture2.params,
        fixture2.payload.clone(),
    ))
    .expect("re-execute ClaimEscrow must settle");
    let ok3 = block_on_ready(reconcile_claim_stage(
        &deps3,
        fixture3.params,
        fixture3.payload.clone(),
    ))
    .expect("re-execute SagaFinalizer AddSidecar must settle");

    // Assert
    assert_eq!(err1, expected_err1);
    assert_eq!(
        err1.disposition(),
        ClaimStageReconcileFailureDisposition::TransientRetry
    );
    let inner_claim = err1.into_claim_stage_error().expect("ClaimStage error");
    assert_eq!(
        inner_claim.downcast_member_source_ref::<StubClaimStageMemberError>(),
        Some(&stub_member)
    );
    assert!(matches!(
        inner_claim.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ClaimEscrow(_)
    ));
    assert_eq!(
        port1.invoked_keys(),
        vec![(fixture1.payload.stage_key, false)]
    );

    assert_eq!(ok2.kind(), ClaimStageReconcileOutcomeKind::ReexecutedOutput);
    let ClaimStageReconcileOutcome::ReexecutedOutput(settled2) = ok2 else {
        panic!("expected ReexecutedOutput on case (2)");
    };
    assert_eq!(settled2.active_fencing_token, token2);
    assert_eq!(
        port2.invoked_keys(),
        vec![(fixture2.payload.stage_key, false)]
    );

    assert_eq!(ok3.kind(), ClaimStageReconcileOutcomeKind::ReexecutedOutput);
    assert_eq!(ok3.operation(), ClaimStageOperation::AddSidecar);
    let ClaimStageReconcileOutcome::ReexecutedOutput(settled3) = ok3 else {
        panic!("expected ReexecutedOutput on case (3)");
    };
    assert_eq!(settled3.active_fencing_token, token2);
    assert_eq!(
        port3.invoked_keys(),
        vec![(fixture3.payload.stage_key, false)]
    );
} // reexecutes_unrecorded_stage_by_key_and_settles_or_surfaces_error

/// Covers: XA-03@v3, BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-OUTPUT@v3
/// Contract: SettleStageOutcome errors from call_idempotency_store surface unchanged inside ClaimStageReconcileError::IdempotencyStore (preserving PostSettlementNotificationLost with opaque PostCommitResponseDropped source and emitted-output refusals as OperatorEscalation) and expect_stage_outcome_settled fails closed with UnexpectedStoreOutput on non-SettleStageOutcome arms.
/// Arrange: (1) lapsed ClaimEscrow lease where the store transitions to PostSettlementNotificationLost during observe_settlement before SettleStageOutcome, and (2) StageLeaseRenewed returned on SettleStageOutcome through ScriptedStorePort and directly into expect_stage_outcome_settled.
/// Act: execute reconcile_claim_stage on both cases and call expect_stage_outcome_settled on StageLeaseRenewed.
/// Assert: exact whole-error equality and OperatorEscalation on all three errors, opaque PostCommitResponseDropped source downcasting on case (1), and exact UnexpectedStoreOutput on direct arm mismatch.
#[test]
fn surfaces_settle_store_errors_unchanged_and_refuses_unexpected_settle_output() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let token2 = FencingToken::initial().advance().expect("token 2");
    let (substitute, store_deps) = seed_lapsed_lease(&fixture, None, true);
    let observed_out = build_matching_output_for_operation(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
        token2,
        SETTLED_AT_MILLIS,
    );

    struct TransitionOnObservePort {
        substitute: idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute,
        output: std::sync::Mutex<Option<ClaimStageOutput>>,
    }
    impl crate::port::IClaimStagePort for TransitionOnObservePort {
        fn invoke<'a>(
            &'a self,
            _params: crate::port::ClaimStagePortParams,
            _payload: crate::port::ClaimStagePayload,
        ) -> crate::port::ClaimStageCallFuture<'a> {
            Box::pin(std::future::ready(Err(
                build_claim_stage_pre_effect_member_error(Default::default()),
            )))
        }
        fn observe_settlement<'a>(
            &'a self,
            _params: crate::port::ClaimStageObservationParams,
            _payload: crate::port::ClaimStageObservationPayload,
        ) -> crate::port::ClaimStageObservationFuture<'a> {
            let transitioned = self.substitute.transition_service_state(
                TransitionSubstituteStateParams {
                    target_state: IdempotencyStoreSubstituteState::PostSettlementNotificationLost,
                },
                TransitionSubstituteStatePayload,
            );
            assert_eq!(
                transitioned.active_state,
                IdempotencyStoreSubstituteState::PostSettlementNotificationLost
            );
            let out = self.output.lock().expect("lock").take().expect("output");
            Box::pin(std::future::ready(Ok(
                ClaimStageSettlementObservation::SettledOutput(Box::new(out)),
            )))
        }
    }

    let deps1 = build_reconcile_deps(
        store_deps,
        fixture.declaration.clone(),
        Arc::new(TransitionOnObservePort {
            substitute,
            output: std::sync::Mutex::new(Some(observed_out)),
        }),
    );

    let resumed_resp = IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        idempotency_store_port::port::StageResumedOrReplayResponse {
            output_form:
                idempotency_store_port::declaration::IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: fixture
                        .params
                        .store_params
                        .plan_params
                        .namespace()
                        .clone(),
                    scope_kind: fixture.payload.stage_key.scope_kind(),
                    custodied_input_slots: fixture
                        .custody_slots
                        .iter()
                        .map(idempotency_store_port::declaration::SingleUseCustodySlot::slot_form)
                        .collect(),
                    expected_outcome_form: fixture.expected_outcome_form.clone(),
                },
            decision: idempotency_store_port::port::StageResumeDecision::ReclaimedInFlight(
                Box::new(idempotency_store_port::port::ResumedInFlightStage {
                    stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
                    active_fencing_token: token2,
                    previous_lapsed_token: FencingToken::initial(),
                    granted_at_unix_millis: RECONCILE_START_MILLIS,
                    lease_expires_at_unix_millis: RECONCILE_START_MILLIS + 5_000,
                    recorded_fingerprint: fixture.fingerprint_record.clone(),
                    recorded_deduplication: Some(fixture.recorded_deduplication.clone()),
                    in_flight_custody_slots: Vec::new(),
                }),
            ),
        },
    ));
    let wrong_settle =
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form:
                idempotency_store_port::declaration::IdempotencyStoreOutputForm::StageLeaseRenewed {
                    namespace: fixture.params.store_params.plan_params.namespace().clone(),
                    scope_kind: fixture.payload.stage_key.scope_kind(),
                },
            stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
            active_fencing_token: token2,
            renewed_at_unix_millis: SETTLED_AT_MILLIS,
            lease_expires_at_unix_millis: SETTLED_AT_MILLIS + 5_000,
        }));
    let wrong_settle_for_direct =
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form:
                idempotency_store_port::declaration::IdempotencyStoreOutputForm::StageLeaseRenewed {
                    namespace: fixture.params.store_params.plan_params.namespace().clone(),
                    scope_kind: fixture.payload.stage_key.scope_kind(),
                },
            stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
            active_fencing_token: token2,
            renewed_at_unix_millis: SETTLED_AT_MILLIS,
            lease_expires_at_unix_millis: SETTLED_AT_MILLIS + 5_000,
        }));
    let scripted_store = ScriptedStorePort::new(vec![Ok(resumed_resp), Ok(wrong_settle)]);
    let store_deps2 = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                scripted_store,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationOverrides::default(),
                    )),
                },
            ),
        )]),
    };
    let out2 = build_matching_output_for_operation(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
        token2,
        SETTLED_AT_MILLIS,
    );
    let deps2 = build_reconcile_deps(
        store_deps2,
        fixture.declaration,
        ScriptedClaimPort::new(
            vec![Ok(ClaimStageSettlementObservation::SettledOutput(
                Box::new(out2),
            ))],
            Vec::new(),
        ),
    );
    let expected_dropped_member =
        IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        };
    let expected_err1 = ClaimStageReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(expected_dropped_member),
        }),
    ));
    let expected_err2 = ClaimStageReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        ),
    ));

    // Act
    let err1 = block_on_ready(reconcile_claim_stage(
        &deps1,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("PostSettlementNotificationLost must surface");
    let err2 = block_on_ready(reconcile_claim_stage(
        &deps2,
        fixture.params,
        fixture.payload,
    ))
    .expect_err("unexpected settle store output must fail");
    let direct_unexpected = expect_stage_outcome_settled(wrong_settle_for_direct)
        .expect_err("non-SettleStageOutcome arm must fail closed with UnexpectedStoreOutput");

    // Assert
    assert_eq!(err1, expected_err1);
    assert_eq!(
        err1.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert!(err1.requires_operator_escalation());
    assert_eq!(
        err1.into_idempotency_store_error()
            .expect("PostSettlementNotificationLost surfaces IdempotencyStoreError")
            .downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&expected_dropped_member)
    );
    assert_eq!(err2, expected_err2);
    assert_eq!(
        err2.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert!(err2.requires_operator_escalation());
    assert_eq!(
        direct_unexpected,
        ClaimStageReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        }
    );
    assert_eq!(
        direct_unexpected.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert!(direct_unexpected.requires_operator_escalation());
} // surfaces_settle_store_errors_unchanged_and_refuses_unexpected_settle_output
