//! Unit tests for `ResumeStageByKey` already-settled, live-lease-conflict, and unresolvable/custody-drift branches of [`super::reconcile_resolution_stage`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespaceOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    ObservedSettlementOutcomeRecordOverrides, ProtocolProductCustodySlotParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, build_idempotency_namespace,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LiveLeaseConflictContextOverrides, PostCustodyEmittedOutputRefusalParams,
    PreCustodyRefusalErrorParams, RecordNotFoundContextOverrides, ReplayedFailureErrorParams,
    build_live_lease_conflict_context, build_record_not_found_context,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, SettledStageReplayOverrides,
    StageLeaseRenewedResponseOverrides, StageResumeDecision, StageResumedOrReplayResponseOverrides,
    build_resumed_in_flight_stage, build_settled_stage_replay, build_stage_lease_renewed_response,
    build_stage_resumed_or_replay_response,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentView,
    build_pq_signed_intent_view, build_signed_intent_product,
};

use super::interface::{
    ResolutionStageReconcileOutcome, ResolutionStageReconcileOutcomeKind,
    ResolutionStageReconcileTarget, ResolutionStageUnresolvableCause,
};
use super::mock::{
    ResolutionStageReconcilePayloadOverrides, build_resolution_stage_reconcile_payload,
};
use super::reconcile_resolution_stage;
use super::settlement::{expect_stage_outcome_settled, expect_stage_resumed_or_replay};
use super::test_harness::{
    ScriptedStagePort, ScriptedStorePort, TEST_BASE_UNIX_MILLIS, TEST_LAPSED_UNIX_MILLIS,
    canonical_outcome_form, make_deps_with_ports, make_exec_key, make_grant_batch_params,
    make_saga_run_key, poll_ready,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-RECORD-ALREADY-SETTLED-OUTPUT@v2, BRANCH-RECONCILE-RECORD-ALREADY-SETTLED-OBSERVED-FAILURE@v2, BRANCH-RECONCILE-RECORD-LIVE-LEASE-CONFLICT@v2
/// Contract: ResumeStageByKey SettledReplay yields AlreadySettledOutput, ReplayedFailure yields AlreadySettledObservedFailure preserving store_error unchanged, and LiveLeaseConflict yields DeferredLiveLeaseConflict preserving store_error unchanged, all with zero port or SettleStageOutcome calls.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning SettledReplay, ReplayedFailure error, and LiveLeaseConflict error on SingleStageKey.
/// Arrange: three SingleStageKey invocations scripted with SettledReplay, ReplayedFailure, and LiveLeaseConflict respectively.
/// Act: invoke reconcile_resolution_stage for each case.
/// Assert: exact outcome kinds (AlreadySettledOutput, AlreadySettledObservedFailure, DeferredLiveLeaseConflict), preserved settled_replay and store_error equality, and zero stage-port or SettleStageOutcome calls.
#[test]
fn resume_stage_handles_already_settled_output_observed_failure_and_live_lease_conflict() {
    // Arrange
    let stage_key = make_exec_key(0x31, TEST_BASE_UNIX_MILLIS);
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("stage.resolution.resume_outcomes".to_owned()),
    });
    let expected_replay = build_settled_stage_replay(SettledStageReplayOverrides::default());
    let settled_output = IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: ns,
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: canonical_outcome_form(),
            }),
            decision: Some(StageResumeDecision::SettledReplay(Box::new(
                expected_replay.clone(),
            ))),
        }),
    ));
    let replayed_err = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        observed_outcome: build_observed_settlement_outcome_record(
            ObservedSettlementOutcomeRecordOverrides::default(),
        ),
    });
    let replayed_err_expected =
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            observed_outcome: build_observed_settlement_outcome_record(
                ObservedSettlementOutcomeRecordOverrides::default(),
            ),
        });
    let live_conflict_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(LiveLeaseConflictContextOverrides::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let live_conflict_expected =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(LiveLeaseConflictContextOverrides::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });

    let make_payload = || {
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        })
    };

    // Act & Assert 1: SettledReplay
    let stage1 = ScriptedStagePort::new(Vec::new());
    let store1 = ScriptedStorePort::new(vec![Ok(settled_output)]);
    let report1 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(store1, stage1.clone()),
        make_grant_batch_params("stage.resolution.resume_outcomes"),
        make_payload(),
    ))
    .expect("SettledReplay succeeds");
    assert_eq!(report1.already_settled_count(), 1);
    assert!(matches!(
        &report1.entries[0].outcome,
        ResolutionStageReconcileOutcome::AlreadySettledOutput(out)
            if out.settled_replay == expected_replay
    ));
    assert_eq!(stage1.call_count(), 0);

    // Act & Assert 2: ReplayedFailure
    let stage2 = ScriptedStagePort::new(Vec::new());
    let store2 = ScriptedStorePort::new(vec![Err(replayed_err)]);
    let report2 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(store2, stage2.clone()),
        make_grant_batch_params("stage.resolution.resume_outcomes"),
        make_payload(),
    ))
    .expect("ReplayedFailure succeeds as per-entry outcome");
    assert_eq!(
        report2.entries[0].outcome_kind(),
        ResolutionStageReconcileOutcomeKind::AlreadySettledObservedFailure
    );
    assert!(matches!(
        &report2.entries[0].outcome,
        ResolutionStageReconcileOutcome::AlreadySettledObservedFailure(rec)
            if *rec.store_error == replayed_err_expected
    ));
    assert_eq!(stage2.call_count(), 0);

    // Act & Assert 3: LiveLeaseConflict
    let stage3 = ScriptedStagePort::new(Vec::new());
    let store3 = ScriptedStorePort::new(vec![Err(live_conflict_err)]);
    let report3 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(store3, stage3.clone()),
        make_grant_batch_params("stage.resolution.resume_outcomes"),
        make_payload(),
    ))
    .expect("LiveLeaseConflict succeeds as deferred entry");
    assert_eq!(report3.deferred_count(), 1);
    assert!(matches!(
        &report3.entries[0].outcome,
        ResolutionStageReconcileOutcome::DeferredLiveLeaseConflict(rec)
            if *rec.store_error == live_conflict_expected
    ));
    assert_eq!(stage3.call_count(), 0);
} // resume_stage_handles_already_settled_output_observed_failure_and_live_lease_conflict

/// Covers: XA-03@v3, BRANCH-RECONCILE-RECORD-RESUME-UNRESOLVABLE-STORE-ERROR-OR-DRIFT@v2
/// Contract: ResumeStageByKey returning RecordNotFound, an unexpected store output variant, or a reclaimed stage whose in_flight_custody_slots count or slot_form diverges from expected custodied_input_slots flags UnresolvableForEscalation with zero port or SettleStageOutcome calls.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning RecordNotFound, StageLeaseRenewed, count-mismatched ReclaimedInFlight, and form-mismatched ReclaimedInFlight.
/// Arrange: four SingleStageKey setups covering each resume unresolvable/drift condition.
/// Act: invoke reconcile_resolution_stage for each case.
/// Assert: each returns UnresolvableForEscalation carrying exact IdempotencyStore, UnexpectedStoreOutput, CustodiedSlotCountMismatch, or CustodiedSlotFormMismatch cause with zero port calls.
#[test]
fn resume_stage_escalates_store_error_unexpected_output_and_custody_drift() {
    // Arrange
    let stage_key = make_exec_key(0x41, TEST_BASE_UNIX_MILLIS);
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("stage.resolution.resume_drift".to_owned()),
    });
    let make_not_found_err = || {
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(RecordNotFoundContextOverrides::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        })
    };
    let not_found_err = make_not_found_err();
    let expected_not_found_cause =
        ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(make_not_found_err()));
    let expected_emitted_output_cause =
        ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            ),
        ));
    let wrong_op = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: ns.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            renewed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            lease_expires_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
            ..Default::default()
        }),
    ));
    let reclaimed_empty_slots = IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: ns.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
                expected_outcome_form: canonical_outcome_form(),
            }),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(stage_key.into_stage_idempotency_key()),
                    granted_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
                    in_flight_custody_slots: Some(Vec::new()),
                    ..Default::default()
                }),
            ))),
        }),
    ));
    let wrong_form_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: Some(SignedIntentView::PqNativeMlDsa87(
                        build_pq_signed_intent_view(Default::default()),
                    )),
                },
            )),
        });
    let reclaimed_wrong_form = IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: ns,
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
                expected_outcome_form: canonical_outcome_form(),
            }),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(stage_key.into_stage_idempotency_key()),
                    granted_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
                    in_flight_custody_slots: Some(vec![wrong_form_slot]),
                    ..Default::default()
                }),
            ))),
        }),
    ));

    // Act & Assert 1: RecordNotFound
    let stage1 = ScriptedStagePort::new(Vec::new());
    let report1 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(
            ScriptedStorePort::new(vec![Err(not_found_err)]),
            stage1.clone(),
        ),
        make_grant_batch_params("stage.resolution.resume_drift"),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("RecordNotFound reports unresolvable entry");
    assert!(matches!(
        &report1.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.cause == expected_not_found_cause
    ));
    assert_eq!(stage1.call_count(), 0);

    // Act & Assert 2: UnexpectedStoreOutput via direct narrowing helpers + EmittedOutputForm via call_idempotency_store
    let narrowed_resume =
        expect_stage_resumed_or_replay(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
            build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                renewed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
                ..Default::default()
            }),
        )));
    assert_eq!(
        narrowed_resume,
        Err(ResolutionStageUnresolvableCause::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    let narrowed_settle =
        expect_stage_outcome_settled(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
            build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                renewed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
                ..Default::default()
            }),
        )));
    assert_eq!(
        narrowed_settle,
        Err(ResolutionStageUnresolvableCause::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    let stage2 = ScriptedStagePort::new(Vec::new());
    let report2 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(ScriptedStorePort::new(vec![Ok(wrong_op)]), stage2.clone()),
        make_grant_batch_params("stage.resolution.resume_drift"),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: Vec::new(),
            }),
        }),
    ))
    .expect("EmittedOutputForm violation reports unresolvable entry");
    assert!(matches!(
        &report2.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.cause == expected_emitted_output_cause
    ));
    assert_eq!(stage2.call_count(), 0);

    // Act & Assert 3: CustodiedSlotCountMismatch
    let stage3 = ScriptedStagePort::new(Vec::new());
    let report3 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(
            ScriptedStorePort::new(vec![Ok(reclaimed_empty_slots)]),
            stage3.clone(),
        ),
        make_grant_batch_params("stage.resolution.resume_drift"),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
            }),
        }),
    ))
    .expect("count drift reports unresolvable entry");
    assert!(matches!(
        &report3.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.cause == ResolutionStageUnresolvableCause::CustodiedSlotCountMismatch {
                expected_count: 1,
                actual_count: 0,
            }
    ));
    assert_eq!(stage3.call_count(), 0);

    // Act & Assert 4: CustodiedSlotFormMismatch
    let stage4 = ScriptedStagePort::new(Vec::new());
    let report4 = poll_ready(reconcile_resolution_stage(
        &make_deps_with_ports(
            ScriptedStorePort::new(vec![Ok(reclaimed_wrong_form)]),
            stage4.clone(),
        ),
        make_grant_batch_params("stage.resolution.resume_drift"),
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            target: Some(ResolutionStageReconcileTarget::SingleStageKey {
                stage_key,
                expected_fingerprint: None,
                custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712,
                )],
            }),
        }),
    ))
    .expect("form drift reports unresolvable entry");
    assert!(matches!(
        &report4.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.cause == ResolutionStageUnresolvableCause::CustodiedSlotFormMismatch {
                slot_index: 0,
                expected_form: SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::EvmEip712
                ),
                actual_form: SingleUseCustodySlotForm::SignedIntent(
                    SignedIntentFormDescriptor::PqNativeMlDsa87
                ),
            }
    ));
    assert_eq!(stage4.call_count(), 0);
} // resume_stage_escalates_store_error_unexpected_output_and_custody_drift
