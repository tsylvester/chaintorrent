//! Unit tests for `ScanBatch` store-scan failure, unexpected-output, empty-batch, scope-mismatch, and corrupt-saga-key branches of [`super::reconcile_first_finder_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordsListedResponseOverrides,
    LapsedSagaRunSummaryOverrides, LapsedStageLeaseSummaryOverrides,
    build_lapsed_records_listed_response, build_lapsed_saga_run_summary,
    build_lapsed_stage_lease_summary, build_stage_lease_renewed_response,
};

use crate::declaration::{FirstFinderBootstrapPhase, FirstFinderStageIdentifier};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderRecoveryAction, FirstFinderStageError, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload,
};
use crate::port::FirstFinderStageLifecycleAction;

use super::dispatch_classify::classify_scan_output;
use super::interface::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurablePhaseAction,
    FirstFinderReconcileEscalationCause, FirstFinderReconcileEscalationReason,
    FirstFinderReconcileRecordOutcome, FirstFinderReconcileTargetKind,
    FirstFinderStageReconcileSourceError, ScanOutputClassification,
};
use super::mock::{
    FirstFinderStageReconcileDepsOverrides, FirstFinderStageReconcileMemberOverrides,
    FirstFinderStageReconcileParamsOverrides, FirstFinderStageReconcilePayloadOverrides,
    build_first_finder_stage_reconcile_deps, build_first_finder_stage_reconcile_member,
    build_first_finder_stage_reconcile_params, build_first_finder_stage_reconcile_payload,
};
use super::reconcile_first_finder_stage;
use super::test::{
    QueueStagePort, QueueStorePort, SyntheticMemberError, block_on_future, expect_unresolvable,
    run_with_tracing_capture,
};

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-SCAN-STORE-FAILURE
/// Contract: When ListLapsedRecords fails across any store disposition, reconcile_first_finder_stage maps store disposition onto FirstFinderStageDisposition and preserves whole IdempotencyStoreError and its inner member source unchanged.
/// Arrange: store port returning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure IdempotencyStoreErrors.
/// Act: invoke reconcile_first_finder_stage with ScanBatch for all four failure dispositions.
/// Assert: each returned FirstFinderStageError equals its whole expected outer error and downcasts to its exact whole IdempotencyStoreError and inner SyntheticMemberError, with zero stage calls.
#[test]
fn reconcile_scan_store_failure_maps_disposition_and_preserves_store_error() -> Result<(), String> {
    // Arrange
    let cases = [
        (
            "value_refusal",
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 100 }),
                unconsumed_single_use_slots: Vec::new(),
            }),
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 100 }),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                    source: Box::new(SyntheticMemberError { code: 100 }),
                    unconsumed_inputs: None,
                },
            }),
            SyntheticMemberError { code: 100 },
        ),
        (
            "pre_effect_failure",
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 101 }),
                unconsumed_single_use_slots: Vec::new(),
            }),
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 101 }),
                unconsumed_single_use_slots: Vec::new(),
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 101 }),
                    unconsumed_inputs: None,
                },
            }),
            SyntheticMemberError { code: 101 },
        ),
        (
            "settled_post_effect_failure",
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 201 }),
            }),
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 201 }),
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                payload: FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                    disposition: FirstFinderPostEffectDisposition::SettledPostEffect,
                    source: Box::new(SyntheticMemberError { code: 201 }),
                },
            }),
            SyntheticMemberError { code: 201 },
        ),
        (
            "ambiguous_in_flight_failure",
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 202 }),
            }),
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(SyntheticMemberError { code: 202 }),
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                payload: FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                    disposition: FirstFinderPostEffectDisposition::AmbiguousInFlight,
                    source: Box::new(SyntheticMemberError { code: 202 }),
                },
            }),
            SyntheticMemberError { code: 202 },
        ),
    ];

    // Act & Assert
    for (case_name, store_err, expected_store_err, expected_outer, expected_inner) in cases {
        let stage_port = QueueStagePort::new(Vec::new());
        let store_port = QueueStorePort::new(vec![Err(store_err)]);
        let deps =
            build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
                stage_members: Some(BTreeMap::from([(
                    FirstFinderStageIdentifier::Bootstrap,
                    build_first_finder_stage_reconcile_member(
                        stage_port.clone(),
                        FirstFinderStageReconcileMemberOverrides::default(),
                    ),
                )])),
                idempotency_store: Some(build_idempotency_store_call_deps(
                    IdempotencyStoreCallDepsOverrides {
                        members: Some(BTreeMap::from([(
                            IdempotencyStoreIdentifier::Redb,
                            build_idempotency_store_registered_member(
                                store_port,
                                IdempotencyStoreRegisteredMemberOverrides::default(),
                            ),
                        )])),
                    },
                )),
            });
        let outcome = block_on_future(reconcile_first_finder_stage(
            &deps,
            build_first_finder_stage_reconcile_params(Default::default()),
            build_first_finder_stage_reconcile_payload(Default::default()),
        ));
        let err = match outcome {
            Err(e) => e,
            Ok(r) => return Err(format!("{case_name}: expected Err, got {r:?}")),
        };
        assert_eq!(err, expected_outer, "{case_name}");
        let downcast = err.downcast_member_source_ref::<IdempotencyStoreError>();
        assert_eq!(downcast, Some(&expected_store_err), "{case_name}");
        assert_eq!(
            downcast.and_then(|e| e.downcast_member_source::<SyntheticMemberError>()),
            Some(&expected_inner),
            "{case_name}"
        );
        assert_eq!(stage_port.call_count(), 0, "{case_name}");
    }
    Ok(())
} // reconcile_scan_store_failure_maps_disposition_and_preserves_store_error

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-SCAN-UNEXPECTED-OUTPUT
/// Contract: When ListLapsedRecords emits a table other than StageLeasesAndOutcomes or a non-LapsedRecordsListed arm, reconcile fails closed with FirstFinderStageReconcileSourceError::UnexpectedStoreScanTable or UnexpectedStoreScanOutput.
/// Arrange: store port returning LapsedRecordsListedResponse whose output_form names StageLeasesAndOutcomes while table_kind is SagaRuns, plus a StageLeaseRenewed output passed to classify_scan_output.
/// Act: invoke reconcile_first_finder_stage on the wrong-table response and invoke classify_scan_output on StageLeaseRenewed.
/// Assert: both return whole expected PreEffectFailure FirstFinderStageErrors downcastable to UnexpectedStoreScanTable(SagaRuns) and UnexpectedStoreScanOutput(ListLapsedRecords, RenewStageLease), with zero stage calls.
#[test]
fn reconcile_scan_refuses_unexpected_store_table_and_unexpected_output_arm() -> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let expected_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_records_per_pass(),
    };
    let wrong_table_resp =
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(expected_form),
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            entries: Some(Vec::new()),
            next_cursor: Some(None),
            ..Default::default()
        });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(wrong_table_resp),
    ))]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port,
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload = build_first_finder_stage_reconcile_payload(Default::default());
    let expected_table_source = FirstFinderStageReconcileSourceError::UnexpectedStoreScanTable {
        actual_table: IdempotencyRecordTableKind::SagaRuns,
    };
    let expected_arm_source = FirstFinderStageReconcileSourceError::UnexpectedStoreScanOutput {
        expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
        actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
    };

    // Act
    let table_result = block_on_future(reconcile_first_finder_stage(&deps, params, payload));
    let arm_result = classify_scan_output(
        FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            Default::default(),
        ))),
    );

    // Assert
    let table_err = match table_result {
        Err(e) => e,
        Ok(r) => return Err(format!("expected UnexpectedStoreScanTable, got {r:?}")),
    };
    let expected_outer = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::DurableJobCustody,
        recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
            disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
            source: Box::new(expected_table_source.clone()),
            unconsumed_inputs: None,
        },
    });
    assert_eq!(table_err, expected_outer);
    assert_eq!(
        table_err.downcast_member_source_ref::<FirstFinderStageReconcileSourceError>(),
        Some(&expected_table_source)
    );

    let arm_err = match arm_result {
        ScanOutputClassification::Failed(e) => e,
        ScanOutputClassification::Listed(r) => {
            return Err(format!("expected UnexpectedStoreScanOutput, got {r:?}"));
        }
    };
    assert_eq!(arm_err, expected_outer);
    assert_eq!(
        arm_err.downcast_member_source_ref::<FirstFinderStageReconcileSourceError>(),
        Some(&expected_arm_source)
    );
    assert_eq!(stage_port.call_count(), 0);
    Ok(())
} // reconcile_scan_refuses_unexpected_store_table_and_unexpected_output_arm

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-SCAN-EMPTY-BATCH
/// Contract: When ListLapsedRecords returns an empty StageLeasesAndOutcomes batch, reconcile invokes neither ResumeStageByKey nor IFirstFinderStagePort::invoke, preserves observed_at_unix_millis and next_cursor, and emits a success outcome event with saturating duration_millis.
/// Arrange: store port returning empty LapsedRecordsListedResponse at observed_at = start + 250 with next_cursor = Some(cursor).
/// Act: invoke reconcile_first_finder_stage inside tracing capture.
/// Assert: returns Ok report with empty records, observed_at_unix_millis = Some(start + 250), preserved next_cursor, single store call, zero stage calls, and telemetry carrying duration_millis = 250 plus reconcile.max_records_per_pass.
#[test]
fn reconcile_scan_empty_batch_returns_empty_report_and_records_duration() -> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let start_ts = 1_700_000_000_000_u64;
    let observed_ts = 1_700_000_000_250_u64;
    let cursor = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x55; 32]),
            stage_identity_digest: Some([0x55; 64]),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let expected_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_records_per_pass(),
    };
    let listed = build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
        output_form: Some(expected_form),
        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        observed_at_unix_millis: Some(observed_ts),
        entries: Some(Vec::new()),
        next_cursor: Some(Some(cursor)),
    });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(listed),
    ))]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            call_started_at_unix_millis: Some(start_ts),
            ..Default::default()
        });

    // Act
    let captured = run_with_tracing_capture(|| {
        block_on_future(reconcile_first_finder_stage(&deps, params, payload))
    });

    // Assert
    let report = captured
        .value
        .map_err(|e| format!("expected empty ScanBatch Ok report: {e}"))?;
    assert_eq!(
        report.target_kind,
        FirstFinderReconcileTargetKind::ScanBatch
    );
    assert_eq!(report.observed_at_unix_millis, Some(observed_ts));
    assert!(report.records.is_empty());
    assert_eq!(report.next_cursor, Some(cursor));
    assert_eq!(store_port.call_count(), 1);
    assert_eq!(stage_port.call_count(), 0);
    assert!(captured.telemetry.events.iter().any(|fields| {
        fields.get("outcome").map(String::as_str) == Some("ok")
            && fields.get("duration_millis").map(String::as_str) == Some("250")
    }));
    assert!(captured.telemetry.events.iter().any(|fields| {
        fields.get("setting").map(String::as_str) == Some("reconcile.max_records_per_pass")
    }));
    Ok(())
} // reconcile_scan_empty_batch_returns_empty_report_and_records_duration

/// Covers: XA-03, FF-03, BRANCH-RECONCILE-SCAN-SKIP-SCOPE-MISMATCH, BRANCH-RECONCILE-SCAN-UNEXPECTED-SAGA-KEY
/// Contract: During ScanBatch, non-admitted execution scopes record SkippedScopeMismatch and SagaRun entries or SagaRun-scoped StageLease keys record UnresolvableForEscalation(UnexpectedSagaRunKey) without aborting the batch or invoking ResumeStageByKey or IFirstFinderStagePort.
/// Arrange: LapsedRecordsListedResponse containing a SagaCompensation StageLease entry, a SagaRun-scoped StageLease entry, and a LapsedRecordEntry::SagaRun entry under an Execute pass.
/// Act: invoke reconcile_first_finder_stage with ScanBatch.
/// Assert: returns Ok report with 1 SkippedScopeMismatch and 2 UnresolvableForEscalation(UnexpectedSagaRunKey, ProtocolInvariant) records, 1 store call, and 0 stage calls.
#[test]
fn reconcile_scan_skips_scope_mismatch_and_escalates_unexpected_saga_keys() -> Result<(), String> {
    // Arrange
    let params =
        build_first_finder_stage_reconcile_params(FirstFinderStageReconcileParamsOverrides {
            phase_action: Some(FirstFinderDurablePhaseAction::Execute {
                target_phase: FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation,
            }),
            max_records_per_pass: Some(3_u16),
            ..Default::default()
        });
    let expected_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_records_per_pass(),
    };
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            correlation_id: Some([0x21; 32]),
            stage_identity_digest: Some([0x21; 64]),
            ..Default::default()
        },
    );
    let corrupt_saga_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x22; 32]),
            stage_identity_digest: Some([0x22; 64]),
            ..Default::default()
        });
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let token_4 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(4_u64),
    });
    let saga_entry_summary = build_lapsed_saga_run_summary(LapsedSagaRunSummaryOverrides {
        lapsed_fencing_token: Some(token_4),
        ..Default::default()
    });
    let expected_saga_entry_key = saga_entry_summary.progress_record.run_key();

    let listed = build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
        output_form: Some(expected_form),
        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        entries: Some(vec![
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(comp_key.into_stage_idempotency_key()),
                    ..Default::default()
                },
            ))),
            LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(corrupt_saga_key),
                    lapsed_fencing_token: Some(token_2),
                    ..Default::default()
                },
            ))),
            LapsedRecordEntry::SagaRun(Box::new(saga_entry_summary)),
        ]),
        next_cursor: Some(None),
        ..Default::default()
    });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Ok(IdempotencyStoreOutput::LapsedRecordsListed(
        Box::new(listed),
    ))]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port.clone(),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload = build_first_finder_stage_reconcile_payload(Default::default());

    // Act
    let report = block_on_future(reconcile_first_finder_stage(&deps, params, payload))
        .map_err(|e| format!("expected Ok report for mixed scan batch: {e}"))?;

    // Assert
    assert_eq!(report.skipped_count(), 1);
    assert_eq!(report.escalation_required_count(), 2);
    assert_eq!(report.records.len(), 3);
    assert_eq!(
        report.records[0],
        FirstFinderReconcileRecordOutcome::SkippedScopeMismatch {
            stage_key: comp_key,
            scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
            lifecycle_action: FirstFinderStageLifecycleAction::Execute,
        }
    );
    let rec1 = expect_unresolvable(&report.records[1])?;
    assert_eq!(rec1.summary.stage_key, corrupt_saga_key);
    assert_eq!(rec1.summary.previous_lapsed_token, Some(token_2));
    assert_eq!(
        rec1.summary.escalation_reason,
        FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey
    );
    assert_eq!(
        rec1.cause,
        FirstFinderReconcileEscalationCause::ProtocolInvariant(
            FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey
        )
    );
    let rec2 = expect_unresolvable(&report.records[2])?;
    assert_eq!(rec2.summary.stage_key, expected_saga_entry_key);
    assert_eq!(rec2.summary.previous_lapsed_token, Some(token_4));
    assert_eq!(
        rec2.summary.escalation_reason,
        FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey
    );
    assert_eq!(store_port.call_count(), 1);
    assert_eq!(stage_port.call_count(), 0);
    Ok(())
} // reconcile_scan_skips_scope_mismatch_and_escalates_unexpected_saga_keys
