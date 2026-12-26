//! Unit tests for `idempotency-store-port/call` resume, replay, output-arm mismatch, and settle error branches of [`super::reconcile_payment_lease`].

use std::sync::Arc;

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal, LeaseLapsedContext,
    LeaseLapsedContextConstructorParams, LiveLeaseConflictContext,
    LiveLeaseConflictContextConstructorParams, PostCustodyEmittedOutputRefusalParams,
    PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port::{
    ExpiredRecordsPurgedResponse, IdempotencyStoreOutput, LapsedRecordsListedResponse,
    SagaRunCheckpointedResponse, SingleUseOutputsClaimedResponse, StageLeaseOrReplayResponse,
    StageLeaseRenewedResponse, StageOutcomeSettledResponse, StageResumedOrReplayResponse,
    build_expired_records_purged_response, build_lapsed_records_listed_response,
    build_saga_run_checkpointed_response, build_single_use_outputs_claimed_response,
    build_stage_lease_or_replay_response, build_stage_lease_renewed_response,
    build_stage_outcome_settled_response, build_stage_resumed_or_replay_response,
};

use crate::declaration::{
    PaymentIdentifier, PaymentLockLifecycleState, PaymentLockReceiptOverrides,
    PaymentLockStatusSnapshotOverrides, PaymentMemberDeclarationOverrides, PaymentOperationKind,
    PaymentSettlementOutput, build_payment_lock_receipt, build_payment_lock_status_snapshot,
    build_payment_member_declaration,
};

use super::test_support_ports::{
    OverrideStorePort, ScriptedPaymentPort, TestOpaqueMemberError,
    build_conformant_output_envelope, build_reconcile_deps, into_shared_payment_port,
    into_shared_store_port, poll_ready_future, setup_settled_stage_in_substitute,
    setup_stage_in_substitute,
};
use super::validation::{expect_stage_outcome_settled, expect_stage_resumed_or_replay};
use super::{
    PaymentReconcileError, PaymentReconcileOutcome, PaymentReconcileParamsOverrides,
    PaymentReconcilePayloadOverrides, build_payment_reconcile_params,
    build_payment_reconcile_payload, reconcile_payment_lease,
};

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-STORE-RESUME-ERROR@v2
/// Contract: reconcile_payment_lease propagates IdempotencyStoreError from ResumeStageByKey verbatim (including LiveLeaseConflict on an active lease, LeaseLapsed refusal, and opaque member errors) without calling IPaymentPort.
/// Arrange: (1) an active non-lapsed lease in IdempotencyStorePortSubstitute, (2) a LeaseLapsed refusal, and (3) an opaque store member error injected on ResumeStageByKey.
/// Act: invoke reconcile_payment_lease against each store state.
/// Assert: all three fail with exact IdempotencyStore errors preserving refusal detail and downcastable opaque member source, with zero IPaymentPort calls.
#[test]
fn reconcile_propagates_store_resume_errors_and_opaque_sources() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());

    // Case 1: active non-lapsed lease in real substitute -> LiveLeaseConflict
    let live_fixture = setup_stage_in_substitute(&params, &payload, false);
    let live_deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        decl.clone(),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(Arc::clone(&live_fixture.substitute)),
    );

    // Case 2: LeaseLapsed refusal detail
    let stage_key = payload.execution_key.into_stage_idempotency_key();
    let lease_duration = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let expected_live_ctx =
        LiveLeaseConflictContext::try_new(LiveLeaseConflictContextConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            stage_key,
            active_fencing_token: live_fixture.initial_token,
            lease_expires_at_unix_millis: stage_key
                .issued_at_unix_millis()
                .saturating_add(lease_duration),
        })
        .expect("valid LiveLeaseConflictContext");
    let expected_live_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                expected_live_ctx,
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let lapsed_ctx = LeaseLapsedContext::try_new(LeaseLapsedContextConstructorParams {
        namespace: params
            .idempotency_store_params
            .plan_params
            .namespace()
            .clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        stage_key,
        lapsed_fencing_token: live_fixture.initial_token,
        lease_expires_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(5_000),
        observed_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(6_000),
    })
    .expect("valid LeaseLapsedContext");
    let lapsed_store_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lapsed_ctx.clone())),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_lapsed_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lapsed_ctx)),
            unconsumed_single_use_slots: Vec::new(),
        });
    let lapsed_store = OverrideStorePort::new(
        Arc::clone(&live_fixture.substitute),
        IdempotencyStoreOperationKind::ResumeStageByKey,
        vec![Err(lapsed_store_err)],
    );
    let lapsed_deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        decl.clone(),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(lapsed_store),
    );

    // Case 3: opaque store member error
    let opaque_store_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(TestOpaqueMemberError {
                label: "redb-resume-io",
            }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_opaque_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(TestOpaqueMemberError {
                label: "redb-resume-io",
            }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let opaque_store = OverrideStorePort::new(
        Arc::clone(&live_fixture.substitute),
        IdempotencyStoreOperationKind::ResumeStageByKey,
        vec![Err(opaque_store_err)],
    );
    let opaque_deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        decl,
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(opaque_store),
    );

    // Act
    let live_res = poll_ready_future(reconcile_payment_lease(&live_deps, params.clone(), payload));
    let lapsed_res = poll_ready_future(reconcile_payment_lease(
        &lapsed_deps,
        params.clone(),
        payload,
    ));
    let opaque_res = poll_ready_future(reconcile_payment_lease(&opaque_deps, params, payload));

    // Assert
    assert_eq!(
        live_res,
        Err(PaymentReconcileError::IdempotencyStore(Box::new(
            expected_live_err
        )))
    );
    assert_eq!(
        lapsed_res,
        Err(PaymentReconcileError::IdempotencyStore(Box::new(
            expected_lapsed_err
        )))
    );
    assert_eq!(
        opaque_res,
        Err(PaymentReconcileError::IdempotencyStore(Box::new(
            expected_opaque_err
        )))
    );
    if let Err(PaymentReconcileError::IdempotencyStore(err)) = opaque_res {
        assert_eq!(
            err.downcast_member_source::<TestOpaqueMemberError>(),
            Some(&TestOpaqueMemberError {
                label: "redb-resume-io",
            })
        );
    }
    assert_eq!(payment_port.inspect_calls(), 0);
    assert_eq!(payment_port.invoke_calls(), 0);
} // reconcile_propagates_store_resume_errors_and_opaque_sources

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-STORE-RESUME-UNEXPECTED-OUTPUT, BRANCH-RECONCILE-STORE-SETTLE-UNEXPECTED-OUTPUT
/// Contract: exhaustive IdempotencyStoreOutput matchers refuse every non-matching variant fail-closed with StoreOutputArmMismatch on both ResumeStageByKey and SettleStageOutcome, and live call_idempotency_store rejects mismatched adapter outputs ahead of IPaymentPort.
/// Arrange: all seven non-matching IdempotencyStoreOutput variants for ResumeStageByKey and SettleStageOutcome, plus an OverrideStorePort returning ExpiredRecordsPurged on ResumeStageByKey.
/// Act: invoke expect_stage_resumed_or_replay and expect_stage_outcome_settled on every mismatched variant and run reconcile_payment_lease over OverrideStorePort.
/// Assert: every matcher call returns exact StoreOutputArmMismatch { expected_operation, actual_operation } and live reconcile_payment_lease fails closed with IdempotencyStore EmittedOutputForm and zero IPaymentPort calls.
#[test]
fn store_output_arm_matchers_refuse_every_unexpected_variant_fail_closed() {
    // Arrange
    let lease_out: StageLeaseOrReplayResponse =
        build_stage_lease_or_replay_response(Default::default());
    let resumed_out: StageResumedOrReplayResponse =
        build_stage_resumed_or_replay_response(Default::default());
    let renewed_out: StageLeaseRenewedResponse =
        build_stage_lease_renewed_response(Default::default());
    let settled_out: StageOutcomeSettledResponse =
        build_stage_outcome_settled_response(Default::default());
    let claimed_out: SingleUseOutputsClaimedResponse =
        build_single_use_outputs_claimed_response(Default::default());
    let saga_out: SagaRunCheckpointedResponse =
        build_saga_run_checkpointed_response(Default::default());
    let listed_out: LapsedRecordsListedResponse =
        build_lapsed_records_listed_response(Default::default());
    let purged_out: ExpiredRecordsPurgedResponse =
        build_expired_records_purged_response(Default::default());

    let resume_bad: Vec<(IdempotencyStoreOutput, IdempotencyStoreOperationKind)> = vec![
        (
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(lease_out.clone())),
            IdempotencyStoreOperationKind::AcquireStageLease,
        ),
        (
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(renewed_out.clone())),
            IdempotencyStoreOperationKind::RenewStageLease,
        ),
        (
            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(settled_out)),
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ),
        (
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(claimed_out)),
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        ),
        (
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(saga_out.clone())),
            IdempotencyStoreOperationKind::CheckpointSagaRun,
        ),
        (
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(listed_out.clone())),
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ),
        (
            IdempotencyStoreOutput::ExpiredRecordsPurged(purged_out.clone()),
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
        ),
    ];
    let settle_bad: Vec<(IdempotencyStoreOutput, IdempotencyStoreOperationKind)> = vec![
        (
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(lease_out)),
            IdempotencyStoreOperationKind::AcquireStageLease,
        ),
        (
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(resumed_out)),
            IdempotencyStoreOperationKind::ResumeStageByKey,
        ),
        (
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(renewed_out)),
            IdempotencyStoreOperationKind::RenewStageLease,
        ),
        (
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                build_single_use_outputs_claimed_response(Default::default()),
            )),
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        ),
        (
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(saga_out)),
            IdempotencyStoreOperationKind::CheckpointSagaRun,
        ),
        (
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(listed_out)),
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ),
        (
            IdempotencyStoreOutput::ExpiredRecordsPurged(purged_out.clone()),
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
        ),
    ];

    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let fixture = setup_stage_in_substitute(&params, &payload, true);
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let store_port = OverrideStorePort::new(
        Arc::clone(&fixture.substitute),
        IdempotencyStoreOperationKind::ResumeStageByKey,
        vec![Ok(IdempotencyStoreOutput::ExpiredRecordsPurged(purged_out))],
    );
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(store_port),
    );

    // Act
    let resume_results: Vec<_> = resume_bad
        .into_iter()
        .map(|(output, actual_operation)| {
            (expect_stage_resumed_or_replay(output), actual_operation)
        })
        .collect();
    let settle_results: Vec<_> = settle_bad
        .into_iter()
        .map(|(output, actual_operation)| (expect_stage_outcome_settled(output), actual_operation))
        .collect();
    let live_res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    for (result, actual_operation) in resume_results {
        assert_eq!(
            result,
            Err(PaymentReconcileError::StoreOutputArmMismatch {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation,
            }),
            "ResumeStageByKey unexpected output variant {}",
            actual_operation.name()
        );
    }
    for (result, actual_operation) in settle_results {
        assert_eq!(
            result,
            Err(PaymentReconcileError::StoreOutputArmMismatch {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation,
            }),
            "SettleStageOutcome unexpected output variant {}",
            actual_operation.name()
        );
    }
    let expected_emitted_err = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
        PostCustodyEmittedOutputRefusalParams {
            disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            declaration_error: None,
        },
    );
    assert_eq!(
        live_res,
        Err(PaymentReconcileError::IdempotencyStore(Box::new(
            expected_emitted_err
        )))
    );
    assert_eq!(payment_port.inspect_calls(), 0);
    assert_eq!(payment_port.invoke_calls(), 0);
} // store_output_arm_matchers_refuse_every_unexpected_variant_fail_closed

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY
/// Contract: when ResumeStageByKey returns SettledReplay, reconcile_payment_lease returns AlreadySettledReplay directly with the stored OutputProducts record and zero IPaymentPort calls.
/// Arrange: an already-settled stage record in real IdempotencyStorePortSubstitute paired with a ScriptedPaymentPort having zero scripted outcomes.
/// Act: invoke reconcile_payment_lease.
/// Assert: returns Ok(AlreadySettledReplay) carrying the exact settled IdempotencyOutcomeRecord, lock_id, operation_kind, and slot statuses with zero inspect/invoke calls.
#[test]
fn reconcile_returns_already_settled_replay_without_invoking_payment_port() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let (substitute, expected_record) = setup_settled_stage_in_substitute(&params, &payload);
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(substitute),
    );

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    match res {
        Ok(PaymentReconcileOutcome::AlreadySettledReplay(replay)) => {
            assert_eq!(replay.lock_id, payload.lock_id);
            assert_eq!(replay.operation_kind, PaymentOperationKind::CreateLock);
            assert_eq!(replay.outcome_record, expected_record);
            assert_eq!(replay.output_slot_statuses.len(), 1);
            assert!(replay.retention_expires_at_unix_millis > payload.reconciled_at_unix_millis);
        }
        other => panic!("expected AlreadySettledReplay, got {other:?}"),
    }
    assert_eq!(payment_port.inspect_calls(), 0);
    assert_eq!(payment_port.invoke_calls(), 0);
} // reconcile_returns_already_settled_replay_without_invoking_payment_port

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-STORE-SETTLE-ERROR
/// Contract: reconcile_payment_lease propagates IdempotencyStoreError verbatim with its opaque member source intact when SettleStageOutcome fails on either OutputProducts or ObservedServiceSettlement.
/// Arrange: a lapsed CreateLock lease in real IdempotencyStorePortSubstitute wrapped by OverrideStorePort failing SettleStageOutcome with an opaque store member error, paired with a conformant ProvisionalLocked snapshot and lock receipt.
/// Act: invoke reconcile_payment_lease.
/// Assert: returns Err(IdempotencyStore) preserving PreEffectFailure disposition and downcastable TestOpaqueMemberError("redb-settle-io").
#[test]
fn reconcile_propagates_store_settle_error_verbatim() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let fixture = setup_stage_in_substitute(&params, &payload, true);
    let snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
        observed_at_unix_seconds: Some(payload.observed_at_unix_seconds),
        ..Default::default()
    });
    let receipt = build_payment_lock_receipt(PaymentLockReceiptOverrides {
        lock_id: Some(payload.lock_id),
        outcome_envelope: Some(build_conformant_output_envelope(
            params.payment_plan_params.outcome_record_version,
            fixture.reclaimed_token,
            payload.reconciled_at_unix_millis,
        )),
        ..Default::default()
    });
    let payment_port = ScriptedPaymentPort::new(
        vec![Ok(snapshot)],
        vec![Ok(PaymentSettlementOutput::Locked(Box::new(receipt)))],
    );
    let settle_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(TestOpaqueMemberError {
            label: "redb-settle-io",
        }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_settle_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(TestOpaqueMemberError {
                label: "redb-settle-io",
            }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let store_port = OverrideStorePort::new(
        Arc::clone(&fixture.substitute),
        IdempotencyStoreOperationKind::SettleStageOutcome,
        vec![Err(settle_err)],
    );
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(payment_port),
        into_shared_store_port(store_port),
    );

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    assert_eq!(
        res,
        Err(PaymentReconcileError::IdempotencyStore(Box::new(
            expected_settle_err
        )))
    );
    if let Err(PaymentReconcileError::IdempotencyStore(err)) = res {
        assert_eq!(
            err.downcast_member_source::<TestOpaqueMemberError>(),
            Some(&TestOpaqueMemberError {
                label: "redb-settle-io",
            })
        );
    }
} // reconcile_propagates_store_settle_error_verbatim
