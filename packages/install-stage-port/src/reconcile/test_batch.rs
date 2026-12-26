//! Unit tests covering `LapsedBatch` scan failures, unexpected store responses, empty batch, rogue `SagaRun` entries, disallowed scopes, custody mismatches, and bounded cursor pagination for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    build_idempotency_store_declaration, build_saga_run_progress_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    RecoveredSingleUseSlotSummaryOverrides, SampleIdempotencyMemberError,
    build_post_custody_emitted_output_refusal_params, build_pre_custody_member_error_params,
    build_recovered_single_use_slot_summary, build_sample_idempotency_member_error,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordsListedResponseOverrides,
    LapsedSagaRunSummaryOverrides, LapsedStageLeaseSummaryOverrides,
    StageLeaseRenewedResponseOverrides, build_lapsed_records_listed_response,
    build_lapsed_saga_run_summary, build_lapsed_stage_lease_summary,
    build_stage_lease_renewed_response,
};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::{InstallOperatingMode, InstallStageFinalityMode};

use super::dispatch::reconcile_install_stage;
use super::interface::{
    InstallStageEscalationReason, InstallStageReconcileEntryOutcome, InstallStageReconcileError,
    InstallStageReconcileMode, InstallStageReconcileTarget,
};
use super::mock::{
    EscalationNeededEntryOverrides, InstallStageReconcilePayloadOverrides,
    ReconciledOutputEntryOverrides, build_escalation_needed_entry,
    build_install_stage_reconcile_params, build_install_stage_reconcile_payload,
    build_reconciled_output_entry,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, ScriptedStorePort,
    advance_substitute_clock, make_conformant_output, make_execution_key,
    make_onboarding_custody_slot, make_reconcile_deps, make_store_deps, make_substitute_store,
    poll_ready, sample_alternate_custody_form, seed_in_flight_stage,
};

/// Covers: XA-03@v3, SI-15@v3, IC-07@v3, BRANCH-RECONCILE-LAPSED-BATCH-SCAN-FAILED@v3, BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-RESPONSE@v3, BRANCH-RECONCILE-LAPSED-BATCH-EMPTY@v3
/// Contract: LapsedBatch propagates store scan errors intact (preserving opaque store member source downcasting), fails closed on mismatched store output variants, and completes cleanly on an empty batch with next_cursor=None.
/// Arrange: scripted store ports returning (1) opaque SampleIdempotencyMemberError, (2) wrong StageLeaseRenewed variant, and (3) real IdempotencyStorePortSubstitute with zero lapsed records.
/// Act: invoke reconcile_install_stage in LapsedBatch mode against each store.
/// Assert: (1) returns LapsedBatchScanFailed with downcastable SampleIdempotencyMemberError, (2) returns UnexpectedStoreResponse, and (3) returns Ok with empty entries, next_cursor=None, and observed_at_unix_millis=Some(INITIAL_TEST_UNIX_MILLIS).
#[test]
fn lapsed_batch_handles_scan_failure_unexpected_variant_and_empty_page() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                ..Default::default()
            },
        )),
        target: Some(InstallStageReconcileTarget::LapsedBatch {
            batch_limit: 4_u16,
            resume_after_key: None,
            filter: None,
        }),
        ..Default::default()
    });
    let decl = build_idempotency_store_declaration(Default::default());
    let member_err = build_sample_idempotency_member_error(Default::default());
    let scan_fail_store =
        ScriptedStorePort::new(vec![Err(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                source: Some(Box::new(member_err.clone())),
                ..Default::default()
            }),
        ))]);
    let stage_port = ScriptedInstallStagePort::new(Vec::new());
    let fail_deps = make_reconcile_deps(
        make_store_deps(decl.clone(), scan_fail_store),
        stage_port.clone(),
    );

    let wrong_output = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: params.store_call_params.plan_params.namespace().clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 4_u16,
            }),
            ..Default::default()
        }),
    ));
    let direct_mismatch = super::validation::expect_lapsed_records_listed(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                    namespace: params.store_call_params.plan_params.namespace().clone(),
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    max_records: 4_u16,
                }),
                ..Default::default()
            },
        ))),
    );
    let wrong_variant_store = ScriptedStorePort::new(vec![Ok(wrong_output)]);
    let wrong_deps = make_reconcile_deps(
        make_store_deps(decl, wrong_variant_store),
        stage_port.clone(),
    );

    let (_sub, empty_store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let empty_deps = make_reconcile_deps(empty_store_deps, stage_port.clone());

    // Act
    let err_scan = poll_ready(reconcile_install_stage(
        &fail_deps,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("scan failure must return Err");
    let err_wrong = poll_ready(reconcile_install_stage(
        &wrong_deps,
        params.clone(),
        payload.clone(),
    ));
    let ok_empty = poll_ready(reconcile_install_stage(&empty_deps, params, payload))
        .expect("empty batch must succeed");

    // Assert
    let expected_scan_err = InstallStageReconcileError::LapsedBatchScanFailed {
        source: Box::new(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                source: Some(Box::new(member_err.clone())),
                ..Default::default()
            }),
        )),
    };
    assert_eq!(err_scan, expected_scan_err);
    assert_eq!(
        err_scan
            .idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>)
            .cloned(),
        Some(member_err)
    );
    assert_eq!(
        direct_mismatch,
        Err(InstallStageReconcileError::UnexpectedStoreResponse {
            expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    let expected_wrong_err = InstallStageReconcileError::LapsedBatchScanFailed {
        source: Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                build_post_custody_emitted_output_refusal_params(
                    PostCustodyEmittedOutputRefusalParamsOverrides {
                        disposition: Some(
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        ),
                        operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                        ..Default::default()
                    },
                ),
            ),
        ),
    };
    assert_eq!(err_wrong, Err(expected_wrong_err));
    assert_eq!(ok_empty.mode, InstallStageReconcileMode::LapsedBatch);
    assert!(ok_empty.entries.is_empty());
    assert_eq!(ok_empty.next_cursor, None);
    assert_eq!(
        ok_empty.observed_at_unix_millis,
        Some(INITIAL_TEST_UNIX_MILLIS)
    );
    assert_eq!(stage_port.invocation_count(), 0_usize);
} // lapsed_batch_handles_scan_failure_unexpected_variant_and_empty_page

/// Covers: XA-03@v3, SI-14@v3, SI-15@v3, IC-07@v3, BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-SAGA-RECORD@v3, BRANCH-RECONCILE-LAPSED-BATCH-DISALLOWED-SCOPE@v3, BRANCH-RECONCILE-LAPSED-BATCH-CUSTODY-MISMATCH@v3
/// Contract: LapsedBatch classifies rogue SagaRun entries, disallowed execution scopes, and mismatched custody summaries as EscalationNeeded without invoking ResumeStageByKey or IInstallStagePort, and continues processing remaining entries in the same page.
/// Arrange: a scripted ListLapsedRecords page containing four entries: (1) LapsedRecordEntry::SagaRun, (2) StageLease with SagaRun key, (3) StageLease with disallowed InnerFamilyCall scope, and (4) StageLease with mismatched custody slot summary.
/// Act: invoke reconcile_install_stage in LapsedBatch mode.
/// Assert: all four entries surface as EscalationNeeded with exact reasons (UnexpectedSagaRunRecord, UnexpectedSagaRunRecord, ExecutionScopeDisallowed, CustodyFormMismatch), ResumeStageByKey is never called, and stage port receives zero calls.
#[test]
fn lapsed_batch_escalates_corrupted_saga_disallowed_scope_and_custody_mismatch_without_blocking() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                ..Default::default()
            },
        )),
        target: Some(InstallStageReconcileTarget::LapsedBatch {
            batch_limit: 4_u16,
            resume_after_key: None,
            filter: None,
        }),
        ..Default::default()
    });
    let saga_progress = build_saga_run_progress_record(Default::default());
    let saga_run_key = saga_progress.run_key();
    let rogue_stage_saga_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        });
    let disallowed_key = make_execution_key(
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
        0x51_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let custody_mismatch_key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x52_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let wrong_slot_summary =
        build_recovered_single_use_slot_summary(RecoveredSingleUseSlotSummaryOverrides {
            slot_form: Some(sample_alternate_custody_form()),
            ..Default::default()
        });
    let listed = build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
        output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
            namespace: params.store_call_params.plan_params.namespace().clone(),
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 4_u16,
        }),
        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        observed_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS.saturating_add(10_000_u64)),
        entries: Some(vec![
            LapsedRecordEntry::SagaRun(Box::new(build_lapsed_saga_run_summary(
                LapsedSagaRunSummaryOverrides {
                    progress_record: Some(saga_progress),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(
                        INITIAL_TEST_UNIX_MILLIS.saturating_add(5_000_u64),
                    ),
                },
            ))),
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(rogue_stage_saga_key),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(
                        INITIAL_TEST_UNIX_MILLIS.saturating_add(5_000_u64),
                    ),
                    input_fingerprint: Some(build_input_fingerprint(Default::default())),
                    deduplication_summary: Some(None),
                    custodied_slot_summaries: Some(Vec::new()),
                },
            ))),
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(disallowed_key.into_stage_idempotency_key()),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(
                        INITIAL_TEST_UNIX_MILLIS.saturating_add(5_000_u64),
                    ),
                    input_fingerprint: Some(build_input_fingerprint(Default::default())),
                    deduplication_summary: Some(None),
                    custodied_slot_summaries: Some(Vec::new()),
                },
            ))),
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(custody_mismatch_key.into_stage_idempotency_key()),
                    lapsed_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(
                        INITIAL_TEST_UNIX_MILLIS.saturating_add(5_000_u64),
                    ),
                    input_fingerprint: Some(build_input_fingerprint(Default::default())),
                    deduplication_summary: Some(None),
                    custodied_slot_summaries: Some(vec![wrong_slot_summary]),
                },
            ))),
        ]),
        next_cursor: Some(None),
    });
    let store = ScriptedStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(listed),
    ))]);
    let decl = build_idempotency_store_declaration(Default::default());
    let stage_port = ScriptedInstallStagePort::new(Vec::new());
    let deps = make_reconcile_deps(make_store_deps(decl, store.clone()), stage_port.clone());

    // Act
    let outcome = poll_ready(reconcile_install_stage(&deps, params, payload))
        .expect("lapsed batch with corrupted entries must complete with escalations");

    // Assert
    assert_eq!(outcome.escalation_needed_count(), 4_usize);
    assert!(outcome.has_escalations());
    assert_eq!(
        store.observed_operations(),
        vec![IdempotencyStoreOperationKind::ListLapsedRecords]
    );
    assert_eq!(stage_port.invocation_count(), 0_usize);
    assert_eq!(
        outcome.entries,
        vec![
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                build_escalation_needed_entry(EscalationNeededEntryOverrides {
                    stage_key: Some(saga_run_key),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(InstallStageEscalationReason::UnexpectedSagaRunRecord {
                        record_key: saga_run_key,
                    }),
                })
            )),
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                build_escalation_needed_entry(EscalationNeededEntryOverrides {
                    stage_key: Some(rogue_stage_saga_key),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(InstallStageEscalationReason::UnexpectedSagaRunRecord {
                        record_key: rogue_stage_saga_key,
                    }),
                })
            )),
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                build_escalation_needed_entry(EscalationNeededEntryOverrides {
                    stage_key: Some(disallowed_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(InstallStageEscalationReason::ExecutionScopeDisallowed {
                        key_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
                        plan_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        finality_mode: InstallStageFinalityMode::Compensable,
                    }),
                })
            )),
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                build_escalation_needed_entry(EscalationNeededEntryOverrides {
                    stage_key: Some(custody_mismatch_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(InstallStageEscalationReason::CustodyFormMismatch {
                        expected_slot_count: 1_usize,
                        actual_slot_count: 1_usize,
                        operating_mode: InstallOperatingMode::FullNetworked,
                    }),
                })
            )),
        ]
    );
} // lapsed_batch_escalates_corrupted_saga_disallowed_scope_and_custody_mismatch_without_blocking

/// Covers: XA-03@v3, SI-15@v3, IC-07@v3, BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT@v3
/// Contract: LapsedBatch paginates deterministically across multiple lapsed records using next_cursor against IdempotencyStorePortSubstitute with virtual-clock advancement and reconciles every page.
/// Arrange: two in-flight CleanInstall leases seeded into IdempotencyStorePortSubstitute with OnboardingSecret custody, virtual clock advanced past checkpoint_lease_ttl_millis, and batch_limit=1.
/// Act: run page 1 (resume_after_key=None) and page 2 (resume_after_key=page1.next_cursor).
/// Assert: page 1 reconciles key 1 and returns Some(cursor), page 2 reconciles key 2 and returns None, and both records settle monotonically with token 2.
#[test]
fn lapsed_batch_paginates_and_reconciles_against_stateful_substitute() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let (substitute, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let key1 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x11_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let key2 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x22_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let slot1 = make_onboarding_custody_slot(0xA1_u8, &input_forms);
    let slot2 = make_onboarding_custody_slot(0xA2_u8, &input_forms);
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key1,
        INITIAL_TEST_UNIX_MILLIS,
        vec![slot1],
    );
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key2,
        INITIAL_TEST_UNIX_MILLIS,
        vec![slot2],
    );
    let lease_ttl = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let now = advance_substitute_clock(&substitute, lease_ttl.saturating_add(1_000_u64));
    let token2 = FencingToken::initial()
        .advance()
        .expect("fencing token 1 must advance to 2");
    let expected_retention = params
        .store_call_params
        .plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(now)
        .expect("retention deadline must not overflow");
    let out1 = make_conformant_output(&params, &input_forms, key1, token2, now, None);
    let out2 = make_conformant_output(&params, &input_forms, key2, token2, now, None);
    let stage_port = ScriptedInstallStagePort::new(vec![Ok(out1.clone()), Ok(out2.clone())]);
    let deps = make_reconcile_deps(store_deps, stage_port);

    // Act
    let page1 = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: 1_u16,
                resume_after_key: None,
                filter: None,
            }),
        }),
    ))
    .expect("page 1 must succeed");
    let page2 = poll_ready(reconcile_install_stage(
        &deps,
        params,
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms),
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: 1_u16,
                resume_after_key: page1.next_cursor,
                filter: None,
            }),
        }),
    ))
    .expect("page 2 must succeed");

    // Assert
    assert_eq!(
        page1.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledOutput(
            Box::new(build_reconciled_output_entry(
                ReconciledOutputEntryOverrides {
                    stage_key: Some(key1),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    output: Some(out1),
                    settled_at_unix_millis: Some(now),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                }
            ))
        )]
    );
    assert_eq!(page1.next_cursor, Some(key1.into_stage_idempotency_key()));
    assert_eq!(
        page2.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledOutput(
            Box::new(build_reconciled_output_entry(
                ReconciledOutputEntryOverrides {
                    stage_key: Some(key2),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    output: Some(out2),
                    settled_at_unix_millis: Some(now),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                }
            ))
        )]
    );
    assert_eq!(page2.next_cursor, None);
} // lapsed_batch_paginates_and_reconciles_against_stateful_substitute
