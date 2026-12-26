//! Unit tests for `reconcile_claim_stage` pre-dispatch validation and `ResumeStageByKey` store error handling in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, InFlightRecordLease, NamespacedStageKey,
    NamespacedStageKeyConstructorParams, StageLeaseGrantParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams,
    PostCustodyEmittedOutputRefusalParams, PreCustodyMemberErrorParams,
    PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseRenewedResponse};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::{ClaimStageIdentifier, ClaimStageOperation};
use crate::port::{
    ClaimStageDeduplicationIdentityConstructorParamsOverrides,
    build_claim_stage_deduplication_identity,
};

use super::encoding::expect_stage_resumed_or_replay;
use super::interface::{ClaimStageReconcileError, ClaimStageReconcileFailureDisposition};
use super::reconcile_claim_stage;
use super::test_harness::{
    INITIAL_UNIX_MILLIS, RECONCILE_START_MILLIS, ScriptedClaimPort, ScriptedStorePort,
    block_on_ready, build_operation_fixture, build_reconcile_deps, seed_lapsed_lease,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v3
/// Contract: reconcile_claim_stage refuses reconcile_started_at_unix_millis == 0 ahead of store or port dispatch with ZeroStartTimestamp.
/// Arrange: valid ClaimEscrow fixture with reconcile_started_at_unix_millis overridden to 0 and empty scripted ports.
/// Act: execute reconcile_claim_stage.
/// Assert: returns Err(ZeroStartTimestamp) with zero observe_settlement or invoke calls.
#[test]
fn refuses_zero_start_timestamp_ahead_of_dispatch() {
    // Arrange
    let mut fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    fixture.payload.reconcile_started_at_unix_millis = 0;
    let claim_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    let deps = build_reconcile_deps(store_deps, fixture.declaration.clone(), claim_port.clone());

    // Act
    let res = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(res, Err(ClaimStageReconcileError::ZeroStartTimestamp));
    assert_eq!(claim_port.observe_call_count(), 0);
    assert!(claim_port.invoked_keys().is_empty());
} // refuses_zero_start_timestamp_ahead_of_dispatch

/// Covers: XA-03@v3, PC-03@v3, BRANCH-RECONCILE-UNSELECTED-OR-MISMATCHED-MEMBER@v3
/// Contract: reconcile_claim_stage refuses an unregistered ClaimStageIdentifier ahead of acceptance, store, or port dispatch.
/// Arrange: valid ClaimEscrow fixture with an empty deps.claim_members map.
/// Act: execute reconcile_claim_stage.
/// Assert: returns Err(UnselectedMember { member_id: EscrowClaim }).
#[test]
fn refuses_unselected_claim_member_ahead_of_dispatch() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let deps = super::interface::ClaimStageReconcileDeps {
        idempotency_store: IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        claim_members: BTreeMap::new(),
    };

    // Act
    let res = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        res,
        Err(ClaimStageReconcileError::UnselectedMember {
            member_id: ClaimStageIdentifier::EscrowClaim,
        })
    );
} // refuses_unselected_claim_member_ahead_of_dispatch

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v3
/// Contract: reconcile_claim_stage runs admit_claim_stage_composition ahead of store or port dispatch and surfaces ClaimStageCompositionRefusal intact.
/// Arrange: ClaimEscrow declaration paired with AddSidecar acceptance_plan_params so admit_claim_stage_composition returns OperationMismatch.
/// Act: execute reconcile_claim_stage.
/// Assert: returns Err(Acceptance(OperationMismatch { ClaimEscrow, AddSidecar })) with zero port calls.
#[test]
fn refuses_unaccepted_composition_ahead_of_store_and_port() {
    // Arrange
    let fixture_escrow = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let fixture_sidecar = build_operation_fixture(
        ClaimStageOperation::AddSidecar,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let claim_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let deps = build_reconcile_deps(
        IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        fixture_escrow.declaration,
        claim_port.clone(),
    );

    // Act
    let res = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture_sidecar.params,
        fixture_sidecar.payload,
    ));

    // Assert
    assert_eq!(
        res,
        Err(ClaimStageReconcileError::Acceptance(
            ClaimStageCompositionRefusal::OperationMismatch {
                declaration_operation: ClaimStageOperation::ClaimEscrow,
                plan_operation: ClaimStageOperation::AddSidecar,
            }
        ))
    );
    assert_eq!(claim_port.observe_call_count(), 0);
    assert!(claim_port.invoked_keys().is_empty());
} // refuses_unaccepted_composition_ahead_of_store_and_port

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-07@v3, BRANCH-RECONCILE-PAYLOAD-PLAN-MISMATCH@v3
/// Contract: reconcile_claim_stage checks StageKeyScopeMismatch ahead of DeduplicationPlanMismatch and refuses cross-scope, cross-operation, or cross-chain payloads before touching the store.
/// Arrange: accepted ClaimEscrow fixture mutated to (1) SagaFinalizer stage key (with also wrong dedup to prove scope precedes dedup), (2) AddSidecar deduplication operation, and (3) Eip155 deduplication chain namespace.
/// Act: execute reconcile_claim_stage on each mutated payload.
/// Assert: returns StageKeyScopeMismatch on case (1) and exact DeduplicationPlanMismatch on cases (2) and (3).
#[test]
fn refuses_payload_scope_operation_and_chain_mismatches_in_order() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let claim_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let deps = build_reconcile_deps(
        IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        fixture.declaration,
        claim_port.clone(),
    );

    let wrong_op_dedup = build_claim_stage_deduplication_identity(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            voucher_spend: Some(None),
            ..Default::default()
        },
    );
    let mut scope_payload = fixture.payload.clone();
    scope_payload.stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    scope_payload.deduplication_identity = wrong_op_dedup.clone();

    let mut op_payload = fixture.payload.clone();
    op_payload.deduplication_identity = wrong_op_dedup;

    let mut ns_payload = fixture.payload.clone();
    ns_payload.deduplication_identity = build_claim_stage_deduplication_identity(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ClaimEscrow),
            caip2_chain_id: Some(
                Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::Eip155,
                    chain_id: 1,
                })
                .expect("valid eip155 chain id"),
            ),
            ..Default::default()
        },
    );

    // Act
    let scope_res = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params.clone(),
        scope_payload,
    ));
    let op_res = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params.clone(),
        op_payload,
    ));
    let ns_res = block_on_ready(reconcile_claim_stage(&deps, fixture.params, ns_payload));

    // Assert
    assert_eq!(
        scope_res,
        Err(ClaimStageReconcileError::StageKeyScopeMismatch {
            expected_scope: ExecutionIdempotencyScopeKind::StageExecution,
            actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        })
    );
    assert_eq!(
        op_res,
        Err(ClaimStageReconcileError::DeduplicationPlanMismatch {
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::AddSidecar,
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        ns_res,
        Err(ClaimStageReconcileError::DeduplicationPlanMismatch {
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::ClaimEscrow,
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    assert_eq!(claim_port.observe_call_count(), 0);
} // refuses_payload_scope_operation_and_chain_mismatches_in_order

/// Covers: XA-03@v3, BRANCH-RECONCILE-RESUME-STORE-ERROR-OR-UNEXPECTED-OUTPUT@v3
/// Contract: reconcile_claim_stage surfaces ResumeStageByKey IdempotencyStoreError unchanged (preserving LiveLeaseConflict as LiveLeaseDeferral, PreEffectFailure as TransientRetry with opaque member-source downcasting, and emitted-output refusals as OperatorEscalation) and expect_stage_resumed_or_replay fails closed with UnexpectedStoreOutput on non-ResumeStageByKey arms.
/// Arrange: (1) live unlapsed lease in IdempotencyStorePortSubstitute triggering LiveLeaseConflict, (2) PreCustodyUnavailable substitute state triggering PreEffectFailure, and (3) StageLeaseRenewed returned on ResumeStageByKey through ScriptedStorePort and directly into expect_stage_resumed_or_replay.
/// Act: execute reconcile_claim_stage on all three arrangements and call expect_stage_resumed_or_replay on StageLeaseRenewed.
/// Assert: exact whole-error equality on all four errors, opaque StorageBackendOffline source downcasting on case (2), exact UnexpectedStoreOutput on direct arm mismatch, and zero claim port calls.
#[test]
fn surfaces_resume_store_errors_unchanged_and_refuses_unexpected_output() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (sub_live, deps_live) = seed_lapsed_lease(&fixture, None, false);
    let claim_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let reconcile_live =
        build_reconcile_deps(deps_live, fixture.declaration.clone(), claim_port.clone());

    let (sub_offline, deps_offline) = seed_lapsed_lease(&fixture, None, true);
    let transitioned = sub_offline.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
        TransitionSubstituteStatePayload,
    );
    assert_eq!(
        transitioned.active_state,
        IdempotencyStoreSubstituteState::PreCustodyUnavailable
    );
    let reconcile_offline = build_reconcile_deps(
        deps_offline,
        fixture.declaration.clone(),
        claim_port.clone(),
    );

    let make_renewed_output = || {
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form:
                idempotency_store_port::declaration::IdempotencyStoreOutputForm::StageLeaseRenewed {
                    namespace: fixture.params.store_params.plan_params.namespace().clone(),
                    scope_kind: fixture.payload.stage_key.scope_kind(),
                },
            stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
            active_fencing_token: FencingToken::initial(),
            renewed_at_unix_millis: RECONCILE_START_MILLIS,
            lease_expires_at_unix_millis: RECONCILE_START_MILLIS + 5_000,
        }))
    };
    let renewed_output = make_renewed_output();
    let renewed_for_direct_check = make_renewed_output();
    let scripted_store = ScriptedStorePort::new(vec![Ok(renewed_output)]);
    let scripted_store_deps = IdempotencyStoreCallDeps {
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
    let reconcile_unexpected =
        build_reconcile_deps(scripted_store_deps, fixture.declaration, claim_port.clone());

    let expected_live_lease = fixture
        .params
        .store_params
        .plan_params
        .timing_policy()
        .grant_stage_lease(StageLeaseGrantParams {
            stage_key: NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
                namespace: fixture.params.store_params.plan_params.namespace().clone(),
                stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
            })
            .expect("valid namespaced stage key"),
            active_fencing_token: FencingToken::initial(),
            granted_at_unix_millis: INITIAL_UNIX_MILLIS,
        })
        .expect("valid initial stage lease");
    let expected_live_err = ClaimStageReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                LiveLeaseConflictContext::from_in_flight_lease(LiveLeaseConflictFromLeaseParams {
                    lease: InFlightRecordLease::Stage(expected_live_lease),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let expected_offline_member = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
    };
    let expected_offline_err = ClaimStageReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(expected_offline_member),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let expected_emitted_refusal = ClaimStageReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        ),
    ));

    // Act
    let live_err = block_on_ready(reconcile_claim_stage(
        &reconcile_live,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("live lease must return LiveLeaseConflict");
    let offline_err = block_on_ready(reconcile_claim_stage(
        &reconcile_offline,
        fixture.params.clone(),
        fixture.payload.clone(),
    ))
    .expect_err("offline store must return PreEffectFailure");
    let unexpected_err = block_on_ready(reconcile_claim_stage(
        &reconcile_unexpected,
        fixture.params,
        fixture.payload,
    ))
    .expect_err("wrong store output arm must fail closed");
    let direct_unexpected_err = expect_stage_resumed_or_replay(renewed_for_direct_check)
        .expect_err("non-ResumeStageByKey arm must fail closed with UnexpectedStoreOutput");

    // Assert
    let _ = sub_live;
    assert_eq!(live_err, expected_live_err);
    assert_eq!(
        live_err.disposition(),
        ClaimStageReconcileFailureDisposition::LiveLeaseDeferral
    );
    assert_eq!(offline_err, expected_offline_err);
    assert_eq!(
        offline_err.disposition(),
        ClaimStageReconcileFailureDisposition::TransientRetry
    );
    assert_eq!(
        offline_err
            .into_idempotency_store_error()
            .expect("offline error surfaces IdempotencyStoreError")
            .downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&expected_offline_member)
    );
    assert_eq!(unexpected_err, expected_emitted_refusal);
    assert_eq!(
        unexpected_err.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert_eq!(
        direct_unexpected_err,
        ClaimStageReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        }
    );
    assert_eq!(claim_port.observe_call_count(), 0);
    assert!(claim_port.invoked_keys().is_empty());
} // surfaces_resume_store_errors_unchanged_and_refuses_unexpected_output
