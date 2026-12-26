//! Unit tests for parameter/target/payload validation, secret-free diagnostics, `std::error::Error::source`, and report summary projections in [`super`].

use std::error::Error;
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::call::{
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS, SingleUseCustodySlotForm,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::FirstFinderBootstrapPhase;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageError, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
};
use crate::port::{
    FirstFinderStageCallFuture, FirstFinderStageLifecycleAction, FirstFinderStagePortParams,
    FirstFinderStagePortPayload, IFirstFinderStagePort,
};

use super::interface::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileEscalationReason,
    FirstFinderReconcileOutcomeKind, FirstFinderReconcileRecordOutcome, FirstFinderReconcileTarget,
    FirstFinderReconcileTargetKey, FirstFinderReconcileTargetKind, FirstFinderStageReconcileParams,
    FirstFinderStageReconcilePayload, FirstFinderStageReconcileSourceError,
    FirstFinderStageReconcileValidationError,
};
use super::mock::{
    FirstFinderReconcileTargetKeyConstructorParamsOverrides,
    FirstFinderReconcileTargetKeyOverrides, FirstFinderReconciledRecordOverrides,
    FirstFinderSettledFailureSummaryOverrides, FirstFinderSettledOutputsSummaryOverrides,
    FirstFinderStageReconcileMemberOverrides,
    FirstFinderStageReconcileNonZeroPayloadParamsOverrides,
    FirstFinderStageReconcileParamsConstructorParamsOverrides,
    FirstFinderStageReconcilePayloadConstructorParamsOverrides,
    FirstFinderStageReconcileReportOverrides, FirstFinderUnresolvableRecordOverrides,
    FirstFinderUnresolvableSummaryOverrides, build_first_finder_reconcile_scan_batch_target,
    build_first_finder_reconcile_target_key,
    build_first_finder_reconcile_target_key_constructor_params,
    build_first_finder_reconciled_record, build_first_finder_settled_failure_summary,
    build_first_finder_settled_outputs_summary, build_first_finder_stage_reconcile_member,
    build_first_finder_stage_reconcile_non_zero_payload_params,
    build_first_finder_stage_reconcile_params_constructor_params,
    build_first_finder_stage_reconcile_payload_constructor_params,
    build_first_finder_stage_reconcile_report, build_first_finder_unresolvable_record,
    build_first_finder_unresolvable_summary,
};
use super::test::SyntheticMemberError;

/// Covers: XA-03@v3, BRANCH-PARAMS-MISSING-STAGE-TABLE, BRANCH-PARAMS-MISSING-RESUME-OPERATION, BRANCH-PARAMS-SCAN-LIMIT-OUT-OF-BOUNDS, BRANCH-PARAMS-VALID
/// Contract: FirstFinderStageReconcileParams::try_new enforces StageLeasesAndOutcomes table admission, ResumeStageByKey operation admission (leaving ListLapsedRecords optional), and 1..=MAX_SCAN_BATCH_RECORDS scan bounds.
/// Arrange: constructor params missing StageLeasesAndOutcomes, missing ResumeStageByKey, with max_records_per_pass = 0 and MAX_SCAN_BATCH_RECORDS + 1, and a least-authority valid params without ListLapsedRecords.
/// Act: invoke FirstFinderStageReconcileParams::try_new on each configuration.
/// Assert: each invalid configuration fails with its exact validation error and the least-authority valid configuration succeeds with matching accessors.
#[test]
fn reconcile_params_try_new_enforces_table_operation_and_scan_bounds() -> Result<(), String> {
    // Arrange
    let saga_only_store =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(IdempotencyStorePlanParams::from_operations(
                DerivedTablePlanParams {
                    namespace: build_idempotency_namespace(Default::default()),
                    timing_policy: build_retention_and_lease_policy(Default::default()),
                    primary_table: IdempotencyRecordTableKind::SagaRuns,
                    additional_tables: Default::default(),
                    primary_operation: IdempotencyStoreOperationKind::CheckpointSagaRun,
                    additional_operations: Default::default(),
                },
            )),
        });
    let no_resume_store =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(IdempotencyStorePlanParams::from_operations(
                DerivedTablePlanParams {
                    namespace: build_idempotency_namespace(Default::default()),
                    timing_policy: build_retention_and_lease_policy(Default::default()),
                    primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    additional_tables: Default::default(),
                    primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                    additional_operations: Default::default(),
                },
            )),
        });
    let resume_only_store =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(IdempotencyStorePlanParams::from_operations(
                DerivedTablePlanParams {
                    namespace: build_idempotency_namespace(Default::default()),
                    timing_policy: build_retention_and_lease_policy(Default::default()),
                    primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    additional_tables: Default::default(),
                    primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    additional_operations: Default::default(),
                },
            )),
        });

    // Act
    let missing_table = FirstFinderStageReconcileParams::try_new(
        build_first_finder_stage_reconcile_params_constructor_params(
            FirstFinderStageReconcileParamsConstructorParamsOverrides {
                store_call_params: Some(saga_only_store),
                ..Default::default()
            },
        ),
    );
    let missing_resume = FirstFinderStageReconcileParams::try_new(
        build_first_finder_stage_reconcile_params_constructor_params(
            FirstFinderStageReconcileParamsConstructorParamsOverrides {
                store_call_params: Some(no_resume_store),
                ..Default::default()
            },
        ),
    );
    let zero_limit = FirstFinderStageReconcileParams::try_new(
        build_first_finder_stage_reconcile_params_constructor_params(
            FirstFinderStageReconcileParamsConstructorParamsOverrides {
                max_records_per_pass: Some(0_u16),
                ..Default::default()
            },
        ),
    );
    let over_limit = FirstFinderStageReconcileParams::try_new(
        build_first_finder_stage_reconcile_params_constructor_params(
            FirstFinderStageReconcileParamsConstructorParamsOverrides {
                max_records_per_pass: Some(MAX_SCAN_BATCH_RECORDS.saturating_add(1_u16)),
                ..Default::default()
            },
        ),
    );
    let valid_least_authority = FirstFinderStageReconcileParams::try_new(
        build_first_finder_stage_reconcile_params_constructor_params(
            FirstFinderStageReconcileParamsConstructorParamsOverrides {
                store_call_params: Some(resume_only_store.clone()),
                max_records_per_pass: Some(MAX_SCAN_BATCH_RECORDS),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        missing_table,
        Err(FirstFinderStageReconcileValidationError::MissingStageTableAdmission)
    );
    assert_eq!(
        missing_resume,
        Err(FirstFinderStageReconcileValidationError::MissingResumeOperationAdmission)
    );
    assert_eq!(
        zero_limit,
        Err(
            FirstFinderStageReconcileValidationError::ScanBatchLimitOutOfBounds {
                actual_records: 0_u16,
                max_records: MAX_SCAN_BATCH_RECORDS,
            }
        )
    );
    assert_eq!(
        over_limit,
        Err(
            FirstFinderStageReconcileValidationError::ScanBatchLimitOutOfBounds {
                actual_records: MAX_SCAN_BATCH_RECORDS.saturating_add(1_u16),
                max_records: MAX_SCAN_BATCH_RECORDS,
            }
        )
    );
    let admitted = valid_least_authority.map_err(|err| format!("expected valid params: {err}"))?;
    assert_eq!(admitted.store_call_params(), &resume_only_store);
    assert_eq!(admitted.max_records_per_pass(), MAX_SCAN_BATCH_RECORDS);
    Ok(())
} // reconcile_params_try_new_enforces_table_operation_and_scan_bounds

/// Covers: XA-03@v3, FF-04, FF-06, BRANCH-TARGET-KEY-SLOTS-EXCEED-MAXIMUM, BRANCH-TARGET-KEY-INELIGIBLE-CUSTODY-SLOT, BRANCH-TARGET-KEY-VALID, BRANCH-PAYLOAD-ZERO-START-TIMESTAMP, BRANCH-PAYLOAD-VALID
/// Contract: FirstFinderReconcileTargetKey::try_new enforces slot count <= MAX_SINGLE_USE_CUSTODY_SLOTS and custody eligibility while preserving repeated valid positional slots, and FirstFinderStageReconcilePayload refuses zero timestamps while admitting nonzero timestamps via try_new and from_nonzero_start.
/// Arrange: 17-slot target key, MemoryOnly secret custody slot at index 1, valid repeated-slot target key, zero-timestamp payload params, and nonzero payload params.
/// Act: invoke try_new on target key and payload constructors plus from_nonzero_start.
/// Assert: oversized and ineligible slots fail with exact errors and upstream source, valid repeated slots succeed, zero timestamp returns ZeroCallStartTimestamp, and valid payloads expose exact accessors.
#[test]
fn target_key_and_payload_constructors_validate_custody_slots_and_timestamps() -> Result<(), String>
{
    // Arrange
    let eligible_slot = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let memory_only_slot =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
        });
    let oversized_slots = vec![eligible_slot; MAX_SINGLE_USE_CUSTODY_SLOTS.saturating_add(1)];

    // Act
    let too_many = FirstFinderReconcileTargetKey::try_new(
        build_first_finder_reconcile_target_key_constructor_params(
            FirstFinderReconcileTargetKeyConstructorParamsOverrides {
                custodied_input_slots: Some(oversized_slots),
                ..Default::default()
            },
        ),
    );
    let ineligible = FirstFinderReconcileTargetKey::try_new(
        build_first_finder_reconcile_target_key_constructor_params(
            FirstFinderReconcileTargetKeyConstructorParamsOverrides {
                custodied_input_slots: Some(vec![eligible_slot, memory_only_slot]),
                ..Default::default()
            },
        ),
    );
    let valid_repeated = FirstFinderReconcileTargetKey::try_new(
        build_first_finder_reconcile_target_key_constructor_params(
            FirstFinderReconcileTargetKeyConstructorParamsOverrides {
                custodied_input_slots: Some(vec![eligible_slot, eligible_slot]),
                ..Default::default()
            },
        ),
    );
    let zero_ts = FirstFinderStageReconcilePayload::try_new(
        build_first_finder_stage_reconcile_payload_constructor_params(
            FirstFinderStageReconcilePayloadConstructorParamsOverrides {
                call_started_at_unix_millis: Some(0_u64),
                ..Default::default()
            },
        ),
    );
    let valid_payload = FirstFinderStageReconcilePayload::try_new(
        build_first_finder_stage_reconcile_payload_constructor_params(
            FirstFinderStageReconcilePayloadConstructorParamsOverrides {
                call_started_at_unix_millis: Some(1_700_000_000_500_u64),
                ..Default::default()
            },
        ),
    );
    let nz_payload = FirstFinderStageReconcilePayload::from_nonzero_start(
        build_first_finder_stage_reconcile_non_zero_payload_params(
            FirstFinderStageReconcileNonZeroPayloadParamsOverrides {
                call_started_at_unix_millis: NonZeroU64::new(1_700_000_000_900_u64),
                target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                    build_first_finder_reconcile_target_key(
                        FirstFinderReconcileTargetKeyOverrides::default(),
                    ),
                ))),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        too_many,
        Err(
            FirstFinderStageReconcileValidationError::CustodiedInputSlotsExceedMaximum {
                actual_count: MAX_SINGLE_USE_CUSTODY_SLOTS.saturating_add(1),
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            }
        )
    );
    let expected_upstream = match memory_only_slot.validate_custody_eligibility() {
        Ok(_) => return Err("expected memory-only slot to fail custody eligibility".to_owned()),
        Err(err) => err,
    };
    assert_eq!(
        ineligible,
        Err(
            FirstFinderStageReconcileValidationError::IneligibleCustodiedInputSlot {
                slot_index: 1,
                slot_form: memory_only_slot,
                source: Box::new(expected_upstream.clone()),
            }
        )
    );
    if let Err(ref err) = ineligible {
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<IdempotencyStoreDeclarationError>());
        assert_eq!(downcast, Some(&expected_upstream));
    }
    let admitted_key =
        valid_repeated.map_err(|err| format!("expected valid repeated slots: {err}"))?;
    assert_eq!(
        admitted_key.custodied_input_slots(),
        &[eligible_slot, eligible_slot]
    );
    assert_eq!(
        zero_ts,
        Err(FirstFinderStageReconcileValidationError::ZeroCallStartTimestamp)
    );
    let admitted_payload = valid_payload.map_err(|err| format!("expected valid payload: {err}"))?;
    assert_eq!(
        admitted_payload.call_started_at_unix_millis(),
        1_700_000_000_500_u64
    );
    assert_eq!(
        admitted_payload.target_kind(),
        FirstFinderReconcileTargetKind::ScanBatch
    );
    assert_eq!(
        nz_payload.call_started_at_unix_millis(),
        1_700_000_000_900_u64
    );
    assert_eq!(
        nz_payload.target_kind(),
        FirstFinderReconcileTargetKind::TargetKey
    );
    Ok(())
} // target_key_and_payload_constructors_validate_custody_slots_and_timestamps

/// Covers: XA-03@v3, BRANCH-DEBUG-DISPLAY-AND-SOURCE-SECRET-FREE, BRANCH-REPORT-SUMMARY-PROJECTION
/// Contract: Debug/Display formatting omits private concrete state, Error::source delegates solely on IneligibleCustodiedInputSlot, and report/outcome/unresolvable accessors project exact counts, keys, borrowed errors, and summaries.
/// Arrange: an opaque non-Debug port holding a sentinel string, validation/source errors, and a report carrying all seven FirstFinderReconcileRecordOutcome variants including a SagaRun unresolvable record and StageError/StoreError records.
/// Act: format Debug/Display, query Error::source, and query report counts, has_unresolvable_records, unresolvable_summaries, execution_stage_key, stage_error, store_error, and into_cause.
/// Assert: private sentinel is absent from Debug output, source() matches delegation rules, and every count, key, borrowed error, and summary matches the independent expected values.
#[test]
fn diagnostics_are_secret_free_and_report_summary_projections_are_exact() {
    struct OpaquePrivatePort {
        private_sentinel: &'static str,
    }
    impl IFirstFinderStagePort for OpaquePrivatePort {
        fn invoke<'a>(
            &'a self,
            params: FirstFinderStagePortParams,
            _payload: FirstFinderStagePortPayload,
        ) -> FirstFinderStageCallFuture<'a> {
            let _ = self.private_sentinel;
            Box::pin(std::future::ready(Err(
                FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                    phase: params.target_phase(),
                    failed_capability: FirstFinderFailedCapability::StageAdmission,
                    recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                    payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                        disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                        source: Box::new(SyntheticMemberError { code: 1 }),
                        unconsumed_inputs: None,
                    },
                }),
            )))
        }
    }

    // Arrange
    let member = build_first_finder_stage_reconcile_member(
        Arc::new(OpaquePrivatePort {
            private_sentinel: "PRIVATE_CONCRETE_SENTINEL_99A1",
        }),
        FirstFinderStageReconcileMemberOverrides::default(),
    );
    let source_err = FirstFinderStageReconcileSourceError::UnexpectedStoreScanTable {
        actual_table: IdempotencyRecordTableKind::SagaRuns,
    };
    let val_err_no_source = FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable;
    let stage_err = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
        failed_capability: FirstFinderFailedCapability::EscrowRaceRegistration,
        recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
            disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
            source: Box::new(SyntheticMemberError { code: 42 }),
            unconsumed_inputs: None,
        },
    });
    let expected_stage_err =
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            failed_capability: FirstFinderFailedCapability::EscrowRaceRegistration,
            recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(SyntheticMemberError { code: 42 }),
                unconsumed_inputs: None,
            },
        });
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(SyntheticMemberError { code: 77 }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_store_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SyntheticMemberError { code: 77 }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x31; 32]),
            stage_identity_digest: Some([0x31; 64]),
            ..Default::default()
        },
    );
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let stage_unresolvable =
        build_first_finder_unresolvable_record(FirstFinderUnresolvableRecordOverrides {
            summary: Some(build_first_finder_unresolvable_summary(
                FirstFinderUnresolvableSummaryOverrides {
                    stage_key: Some(exec_key.into_stage_idempotency_key()),
                    escalation_reason: Some(FirstFinderReconcileEscalationReason::StagePortFailure),
                    ..Default::default()
                },
            )),
            cause: Some(FirstFinderReconcileEscalationCause::StageError(Box::new(
                stage_err,
            ))),
        });
    let store_unresolvable =
        build_first_finder_unresolvable_record(FirstFinderUnresolvableRecordOverrides {
            summary: Some(build_first_finder_unresolvable_summary(
                FirstFinderUnresolvableSummaryOverrides {
                    stage_key: Some(saga_key),
                    escalation_reason: Some(
                        FirstFinderReconcileEscalationReason::StoreResumeFailure,
                    ),
                    ..Default::default()
                },
            )),
            cause: Some(FirstFinderReconcileEscalationCause::StoreError(Box::new(
                store_err,
            ))),
        });
    let expected_summaries = vec![stage_unresolvable.summary(), store_unresolvable.summary()];
    let scan_target = FirstFinderReconcileTarget::ScanBatch(Box::new(
        build_first_finder_reconcile_scan_batch_target(Default::default()),
    ));

    // Act
    let member_debug = format!("{member:?}");
    let cause_display = format!("{}", stage_unresolvable.cause);
    let cause_debug = format!("{:?}", stage_unresolvable.cause);
    let source_err_display = format!("{source_err}");
    let val_err_display = format!("{val_err_no_source}");
    let stage_exec_key = stage_unresolvable.execution_stage_key();
    let store_exec_key = store_unresolvable.execution_stage_key();
    let stage_err_matches = stage_unresolvable.stage_error() == Some(&expected_stage_err);
    let stage_err_source = stage_unresolvable
        .stage_error()
        .and_then(|e| e.downcast_member_source_ref::<SyntheticMemberError>())
        .copied();
    let stage_has_store_err = stage_unresolvable.store_error().is_some();
    let store_has_stage_err = store_unresolvable.stage_error().is_some();
    let store_err_matches = store_unresolvable.store_error() == Some(&expected_store_err);
    let store_err_source = store_unresolvable
        .store_error()
        .and_then(|e| e.downcast_member_source::<SyntheticMemberError>())
        .copied();

    let report =
        build_first_finder_stage_reconcile_report(FirstFinderStageReconcileReportOverrides {
            records: Some(vec![
                FirstFinderReconcileRecordOutcome::Reconciled(Box::new(
                    build_first_finder_reconciled_record(FirstFinderReconciledRecordOverrides {
                        stage_key: Some(exec_key),
                        ..Default::default()
                    }),
                )),
                FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(Box::new(
                    build_first_finder_settled_outputs_summary(
                        FirstFinderSettledOutputsSummaryOverrides {
                            stage_key: Some(exec_key),
                            ..Default::default()
                        },
                    ),
                )),
                FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(Box::new(
                    build_first_finder_settled_failure_summary(
                        FirstFinderSettledFailureSummaryOverrides {
                            stage_key: Some(exec_key),
                            ..Default::default()
                        },
                    ),
                )),
                FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                    stage_key: exec_key,
                    active_fencing_token: build_fencing_token(
                        FencingTokenConstructorParamsOverrides {
                            sequence: Some(3_u64),
                        },
                    ),
                },
                FirstFinderReconcileRecordOutcome::SkippedRecordAbsent {
                    stage_key: exec_key,
                },
                FirstFinderReconcileRecordOutcome::SkippedScopeMismatch {
                    stage_key: exec_key,
                    scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
                    lifecycle_action: FirstFinderStageLifecycleAction::Execute,
                },
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
                    stage_unresolvable,
                )),
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
                    store_unresolvable,
                )),
            ]),
            ..Default::default()
        });
    let consumed_cause = build_first_finder_unresolvable_record(Default::default()).into_cause();

    // Assert
    assert!(member_debug.contains("FirstFinderStageReconcileMember"));
    assert!(!member_debug.contains("PRIVATE_CONCRETE_SENTINEL_99A1"));
    assert!(cause_display.contains("stage_error"));
    assert!(cause_debug.contains("StageError"));
    assert!(source_err_display.contains("saga_runs"));
    assert!(val_err_display.contains("foreground"));
    assert!(source_err.source().is_none());
    assert!(val_err_no_source.source().is_none());
    assert_eq!(stage_exec_key, Some(exec_key));
    assert_eq!(store_exec_key, None);
    assert!(stage_err_matches);
    assert_eq!(stage_err_source, Some(SyntheticMemberError { code: 42 }));
    assert!(!stage_has_store_err);
    assert!(!store_has_stage_err);
    assert!(store_err_matches);
    assert_eq!(store_err_source, Some(SyntheticMemberError { code: 77 }));
    assert_eq!(
        scan_target.kind(),
        FirstFinderReconcileTargetKind::ScanBatch
    );
    assert_eq!(report.reconciled_count(), 1);
    assert_eq!(report.already_settled_count(), 2);
    assert_eq!(report.skipped_count(), 3);
    assert_eq!(report.escalation_required_count(), 2);
    assert!(report.has_unresolvable_records());
    assert_eq!(report.unresolvable_summaries(), expected_summaries);
    let outcome_kinds: Vec<_> = report
        .records
        .iter()
        .map(FirstFinderReconcileRecordOutcome::kind)
        .collect();
    assert_eq!(
        outcome_kinds,
        vec![
            FirstFinderReconcileOutcomeKind::Reconciled,
            FirstFinderReconcileOutcomeKind::AlreadySettledOutputs,
            FirstFinderReconcileOutcomeKind::AlreadySettledObservedFailure,
            FirstFinderReconcileOutcomeKind::SkippedLiveLeaseConflict,
            FirstFinderReconcileOutcomeKind::SkippedRecordAbsent,
            FirstFinderReconcileOutcomeKind::SkippedScopeMismatch,
            FirstFinderReconcileOutcomeKind::UnresolvableForEscalation,
            FirstFinderReconcileOutcomeKind::UnresolvableForEscalation,
        ]
    );
    assert_eq!(
        report.records[0].stage_key(),
        exec_key.into_stage_idempotency_key()
    );
    assert_eq!(report.records[7].stage_key(), saga_key);
    assert_eq!(
        consumed_cause,
        FirstFinderReconcileEscalationCause::ProtocolInvariant(
            FirstFinderReconcileEscalationReason::PostInvokeOutputConformance
        )
    );
} // diagnostics_are_secret_free_and_report_summary_projections_are_exact
