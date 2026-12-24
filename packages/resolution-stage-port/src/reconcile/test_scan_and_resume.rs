//! Unit tests for `ListLapsedRecords` discovery and scanned custody-slot validation branches of [`super::reconcile_resolution_stage`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, MAX_SINGLE_USE_CUSTODY_SLOTS,
    SingleUseCustodySlotForm, build_idempotency_namespace,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    RecoveredSingleUseSlotSummary,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordsListedResponseOverrides,
    LapsedSagaRunSummary, LapsedSagaRunSummaryOverrides, LapsedStageLeaseSummaryOverrides,
    StageLeaseRenewedResponseOverrides, build_lapsed_records_listed_response,
    build_lapsed_saga_run_summary, build_lapsed_stage_lease_summary,
    build_stage_lease_renewed_response,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::interface::{
    ResolutionStageReconcileError, ResolutionStageReconcileOutcome,
    ResolutionStageUnresolvableCause,
};
use super::mock::{
    ResolutionStageReconcilePayloadOverrides, build_resolution_stage_reconcile_payload,
};
use super::reconcile_resolution_stage;
use super::settlement::expect_lapsed_records_listed;
use super::test_harness::{
    ScriptedStagePort, ScriptedStorePort, SentinelMemberError, TEST_BASE_UNIX_MILLIS,
    TEST_LAPSED_UNIX_MILLIS, make_deps_with_ports, make_exec_key, make_grant_batch_params,
    make_prefetch_params, make_saga_run_key, poll_ready,
};

/// Covers: XA-03@v2, BRANCH-RECONCILE-LIST-LAPSED-STORE-ERROR
/// Contract: when ListLapsedRecords returns Err(store_error), reconcile_resolution_stage surfaces store_error unchanged with opaque member source intact and invokes IResolutionStagePort zero times.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning PreEffectFailure carrying SentinelMemberError { code: 501 }; ScriptedStagePort with zero responses.
/// Arrange: ScriptedStorePort yielding IdempotencyStoreError::from_pre_custody_member with SentinelMemberError { code: 501 }.
/// Act: invoke reconcile_resolution_stage with ScanLapsedBatch.
/// Assert: returns exact Err(ResolutionStageReconcileError::IdempotencyStore(expected_store_err)) whose source downcasts to SentinelMemberError { code: 501 } and stage port call_count == 0.
#[test]
fn list_lapsed_store_error_surfaces_unchanged_without_invoking_stage_port() {
    // Arrange
    let make_store_err = || {
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SentinelMemberError { code: 501 }),
            unconsumed_single_use_slots: Vec::new(),
        })
    };
    let expected_err = ResolutionStageReconcileError::IdempotencyStore(Box::new(make_store_err()));
    let store = ScriptedStorePort::new(vec![Err(make_store_err())]);
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store, stage.clone());
    let params = make_grant_batch_params("stage.resolution.list_err");
    let payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        });

    // Act
    let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

    // Assert
    let err = result.expect_err("ListLapsedRecords store failure must return Err");
    assert_eq!(err, expected_err);
    assert_eq!(
        err.source()
            .and_then(|s| s.source())
            .and_then(|inner| inner.downcast_ref::<SentinelMemberError>()),
        Some(&SentinelMemberError { code: 501 })
    );
    assert_eq!(stage.call_count(), 0);
} // list_lapsed_store_error_surfaces_unchanged_without_invoking_stage_port

/// Covers: XA-03@v2, BRANCH-RECONCILE-LIST-LAPSED-UNEXPECTED-OUTPUT-OR-TABLE
/// Contract: expect_lapsed_records_listed fails closed with exact UnexpectedStoreOutput on non-ListLapsedRecords store output arms, and reconcile_resolution_stage fails closed ahead of reclaiming any stage lease when ListLapsedRecords returns a SagaRuns table_kind, a SagaRun entry, a StageLease entry carrying a SagaRun key, or an EmittedOutputForm mismatch from call_idempotency_store.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning malformed ListLapsedRecords responses; ScriptedStagePort with zero responses.
/// Arrange: StageLeaseRenewed passed to expect_lapsed_records_listed plus three ScriptedStorePort LapsedRecordsListed responses (table_kind SagaRuns, LapsedRecordEntry::SagaRun, and StageLease carrying a SagaRun key).
/// Act: invoke expect_lapsed_records_listed directly and invoke reconcile_resolution_stage against each cross-table scripted store response.
/// Assert: expect_lapsed_records_listed returns exact UnexpectedStoreOutput and every cross-table scan returns exact UnexpectedLapsedRecordTable with zero ResumeStageByKey or stage-port calls.
#[test]
fn list_lapsed_rejects_unexpected_output_or_cross_table_saga_records() {
    // Arrange
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("stage.resolution.bad_scan".to_owned()),
    });
    let wrong_op_output = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: ns.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
            stage_key: Some(
                make_exec_key(0x01, TEST_BASE_UNIX_MILLIS).into_stage_idempotency_key(),
            ),
            renewed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            lease_expires_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 5_000),
            ..Default::default()
        }),
    ));
    let wrong_table_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: ns.clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 16,
            }),
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            entries: Some(Vec::new()),
            next_cursor: Some(None),
        }),
    ));
    let saga_entry_summary: LapsedSagaRunSummary =
        build_lapsed_saga_run_summary(LapsedSagaRunSummaryOverrides::default());
    let saga_entry_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: ns.clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 16,
            }),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            entries: Some(vec![LapsedRecordEntry::SagaRun(Box::new(
                saga_entry_summary,
            ))]),
            next_cursor: Some(None),
        }),
    ));
    let saga_key_in_stage_entry = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: ns,
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 16,
            }),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            entries: Some(vec![LapsedRecordEntry::StageLease(Box::new(
                build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::SagaRun),
                            issued_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))]),
            next_cursor: Some(None),
        }),
    ));

    // Act & Assert — direct store output narrowing
    let narrowed_wrong_op = expect_lapsed_records_listed(wrong_op_output);
    assert_eq!(
        narrowed_wrong_op,
        Err(ResolutionStageReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );

    let cases = [
        (
            wrong_table_output,
            ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                actual_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
        (
            saga_entry_output,
            ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                actual_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
        (
            saga_key_in_stage_entry,
            ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                actual_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
    ];

    for (response, expected_err) in cases {
        let store = ScriptedStorePort::new(vec![Ok(response)]);
        let stage = ScriptedStagePort::new(Vec::new());
        let deps = make_deps_with_ports(store.clone(), stage.clone());
        let params = make_grant_batch_params("stage.resolution.bad_scan");
        let payload =
            build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
                run_key: Some(make_saga_run_key()),
                reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
                ..Default::default()
            });

        // Act
        let result = poll_ready(reconcile_resolution_stage(&deps, params, payload));

        // Assert
        assert_eq!(result, Err(expected_err));
        assert_eq!(
            store.recorded_ops(),
            vec![IdempotencyStoreOperationKind::ListLapsedRecords]
        );
        assert_eq!(stage.call_count(), 0);
    }
} // list_lapsed_rejects_unexpected_output_or_cross_table_saga_records

/// Covers: XA-03@v2, BRANCH-RECONCILE-LIST-LAPSED-EMPTY@v2
/// Contract: when ListLapsedRecords returns zero entries, reconcile_resolution_stage makes zero ResumeStageByKey or port calls and emits a pass-outcome tracing event with duration_millis = observed_at.saturating_sub(reconciled_at).
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning empty LapsedRecordsListedResponse at observed_at = TEST_LAPSED_UNIX_MILLIS + 35.
/// Arrange: ScriptedStorePort returning empty entries with observed_at_unix_millis = TEST_LAPSED_UNIX_MILLIS + 35 and armed telemetry_capture::capture::arm.
/// Act: invoke reconcile_resolution_stage with ScanLapsedBatch.
/// Assert: returns Ok(report) with empty entries, observed_at_unix_millis == TEST_LAPSED_UNIX_MILLIS + 35, zero port calls, and telemetry duration_millis == 35.
#[test]
fn list_lapsed_empty_returns_empty_report_and_records_duration() {
    // Arrange
    let capture = arm(ArmCaptureParams {
        targets: vec!["resolution_stage_port::reconcile".to_owned()],
        max_records: 8,
    });
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("stage.resolution.empty".to_owned()),
    });
    let store = ScriptedStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(build_lapsed_records_listed_response(
            LapsedRecordsListedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                    namespace: ns,
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    max_records: 16,
                }),
                table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS + 35),
                entries: Some(Vec::new()),
                next_cursor: Some(None),
            },
        )),
    ))]);
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let params = make_grant_batch_params("stage.resolution.empty");
    let payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        });

    // Act
    let report = poll_ready(reconcile_resolution_stage(&deps, params, payload))
        .expect("empty scan must succeed");
    let telemetry = capture.finish();

    // Assert
    assert!(report.entries.is_empty());
    assert_eq!(report.observed_at_unix_millis, TEST_LAPSED_UNIX_MILLIS + 35);
    assert_eq!(report.next_cursor, None);
    assert_eq!(
        store.recorded_ops(),
        vec![IdempotencyStoreOperationKind::ListLapsedRecords]
    );
    assert_eq!(stage.call_count(), 0);
    assert_eq!(
        telemetry
            .events
            .last()
            .and_then(|ev| ev.field("duration_millis")),
        Some("35")
    );
} // list_lapsed_empty_returns_empty_report_and_records_duration

/// Covers: XA-03@v2, PR-10, PR-11, LC-12, BRANCH-RECONCILE-RECORD-SCANNED-CUSTODY-SLOT-INCOMPATIBLE@v2
/// Contract: in ScanLapsedBatch, a scanned record whose custodied_slot_summaries exceed MAX_SINGLE_USE_CUSTODY_SLOTS or contain a slot incompatible with accepted_input_form is flagged UnresolvableForEscalation with reclaimed_fencing_token == None without invoking ResumeStageByKey or IResolutionStagePort and without aborting other entries.
/// Boundary: resolution-stage-port::reconcile -> IIdempotencyStorePort.
/// Mocked: ScriptedStorePort returning two incompatible LapsedStageLeaseSummary entries (one oversized, one wrong slot form for PrefetchSetMatch).
/// Arrange: PrefetchSetMatch params and two scanned StageLease entries: key A with 17 custody slot summaries and key B with 1 SignedIntent slot summary.
/// Act: invoke reconcile_resolution_stage under telemetry_capture::capture::arm.
/// Assert: report has 2 UnresolvableForEscalation entries with exact CustodiedSlotCountMismatch and IncompatibleCustodiedSlot causes, reclaimed_fencing_token == None, zero ResumeStageByKey or port calls, and setting event declaration.max_single_use_custody_slots emitted.
#[test]
fn scanned_record_with_incompatible_or_oversized_custody_slots_escalates_without_aborting_batch() {
    // Arrange
    let capture = arm(ArmCaptureParams {
        targets: vec!["resolution_stage_port::reconcile".to_owned()],
        max_records: 16,
    });
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("stage.resolution.scan_bad_slots".to_owned()),
    });
    let key_a = make_exec_key(0x11, TEST_BASE_UNIX_MILLIS);
    let key_b = make_exec_key(0x22, TEST_BASE_UNIX_MILLIS);
    let evm_slot_summary = RecoveredSingleUseSlotSummary::from_slot_form(
        0,
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
    );
    let oversized_summaries = (0..=MAX_SINGLE_USE_CUSTODY_SLOTS)
        .map(|i| {
            RecoveredSingleUseSlotSummary::from_slot_form(
                u16::try_from(i).expect("index fits in u16"),
                SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            )
        })
        .collect();
    let listed = build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
        output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
            namespace: ns,
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 16,
        }),
        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        observed_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
        entries: Some(vec![
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(key_a.into_stage_idempotency_key()),
                    custodied_slot_summaries: Some(oversized_summaries),
                    ..Default::default()
                },
            ))),
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(key_b.into_stage_idempotency_key()),
                    custodied_slot_summaries: Some(vec![evm_slot_summary]),
                    ..Default::default()
                },
            ))),
        ]),
        next_cursor: Some(None),
    });
    let store = ScriptedStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(listed),
    ))]);
    let stage = ScriptedStagePort::new(Vec::new());
    let deps = make_deps_with_ports(store.clone(), stage.clone());
    let params = make_prefetch_params("stage.resolution.scan_bad_slots");
    let payload =
        build_resolution_stage_reconcile_payload(ResolutionStageReconcilePayloadOverrides {
            run_key: Some(make_saga_run_key()),
            reconciled_at_unix_millis: Some(TEST_LAPSED_UNIX_MILLIS),
            ..Default::default()
        });

    // Act
    let report = poll_ready(reconcile_resolution_stage(&deps, params, payload))
        .expect("per-record escalation must not abort pass");
    let telemetry = capture.finish();

    // Assert
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.unresolvable_count(), 2);
    assert!(report.has_unresolvable_entries());
    assert!(matches!(
        &report.entries[0].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.reclaimed_fencing_token.is_none()
                && rec.previous_lapsed_token == Some(FencingToken::initial())
                && rec.cause == ResolutionStageUnresolvableCause::CustodiedSlotCountMismatch {
                    expected_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
                    actual_count: MAX_SINGLE_USE_CUSTODY_SLOTS + 1,
                }
    ));
    assert!(matches!(
        &report.entries[1].outcome,
        ResolutionStageReconcileOutcome::UnresolvableForEscalation(rec)
            if rec.reclaimed_fencing_token.is_none()
                && rec.cause == ResolutionStageUnresolvableCause::IncompatibleCustodiedSlot {
                    slot_index: 0,
                    slot_form: SingleUseCustodySlotForm::SignedIntent(
                        SignedIntentFormDescriptor::EvmEip712
                    ),
                }
    ));
    assert_eq!(
        store.recorded_ops(),
        vec![IdempotencyStoreOperationKind::ListLapsedRecords]
    );
    assert_eq!(stage.call_count(), 0);
    assert!(
        telemetry
            .events
            .iter()
            .any(|ev| ev.field("setting") == Some("declaration.max_single_use_custody_slots"))
    );
} // scanned_record_with_incompatible_or_oversized_custody_slots_escalates_without_aborting_batch
