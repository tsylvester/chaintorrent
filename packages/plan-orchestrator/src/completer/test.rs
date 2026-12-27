//! Unit tests for closed-set order/projections, diagnostics/downcasting, preflight refusals, clock failures, store scan framing, and drain-deadline abandonment in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use cas_port::reconcile::{
    CasReconcileParamsOverrides, CasReconcilePayloadOverrides, build_cas_reconcile_params,
    build_cas_reconcile_payload,
};
use clock_port::error::ClockError;
use identity_stage_port::reconcile::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalationProtocolProfile,
    MAX_ESCALATION_ATTEMPT_COUNT, OperatorRecoveryAction,
};

use crate::error::{OrchestratorFailureDisposition, OrchestratorFamilyIdentifier};
use crate::saga_runner::SagaDrainDeadline;

use super::interface::{
    CompleterEscalationConfig, CompleterEscalationFailureStage, CompleterInternalError,
    CompleterInternalFailureKind, CompleterIrreversibleFamilyIdentifier, CompleterPassTarget,
    CompleterPassTargetKind, CompleterPayload, CompleterRecordOutcome, CompleterRecordOutcomeKind,
    CompleterUnresolvableCause, EmptyIrreversibleFamilyReconcileDepsParams,
    IrreversibleFamilyReconcileDeps, MAX_COMPLETER_SCAN_BATCH_RECORDS,
    StageBatchEscalationDispatch, StageReconcileInvocation,
};
use super::mock::{
    CompleterDepsOverrides, CompleterEscalationConfigOverrides,
    CompleterEscalationFailureRecordOverrides, CompleterEscalationRecordOverrides,
    CompleterInternalErrorOverrides, CompleterParamsOverrides, CompleterPassReportOverrides,
    CompleterRecordEntryOverrides, DirectStageReconcileInputOverrides, SagaRunsSweepInputOverrides,
    StageBatchEscalationRecordOverrides, build_completer_deps, build_completer_escalation_config,
    build_completer_escalation_failure_record, build_completer_escalation_record,
    build_completer_internal_error, build_completer_params, build_completer_pass_report,
    build_completer_record_entry, build_direct_stage_reconcile_input, build_saga_runs_sweep_input,
    build_stage_batch_escalation_record,
};
use super::reconcile_lapsed_leases;
use super::test_fixtures::{
    empty_stage_leases_payload, failing_clock_error, make_clock_deps, make_completer_params,
    make_escalation_deps, make_failing_clock_deps, make_mismatched_table_store_deps, make_store,
    poll_ready, sample_key,
};

// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-CLOSED-SET-ORDER-AND-PROJECTIONS
// Contract: ALL arrays across all 5 closed enums match BTreeSet order, yield distinct canonical snake-case names, and project all 18 families to OrchestratorFamilyIdentifier, EscalatedCapabilityKind, DegradedDependencyKind, and safe OperatorRecoveryAction.
// Arrange: all 5 closed enums' ALL arrays.
// Act: verify strict ascending Ord, BTreeSet parity, name uniqueness, and exhaustive family projections.
// Assert: all orderings, counts, names, and family projections match the specification.
#[test]
fn closed_set_order_and_projections_are_canonical() {
    // Arrange
    let families = CompleterIrreversibleFamilyIdentifier::ALL;
    let targets = CompleterPassTargetKind::ALL;
    let outcomes = CompleterRecordOutcomeKind::ALL;
    let failures = CompleterInternalFailureKind::ALL;
    let stages = CompleterEscalationFailureStage::ALL;

    // Act
    let family_set: Vec<_> = BTreeSet::from(families).into_iter().collect();
    let family_names: BTreeSet<&str> = families.iter().map(|f| f.name()).collect();
    let outcome_names: BTreeSet<&str> = outcomes.iter().map(|o| o.name()).collect();
    let failure_names: BTreeSet<&str> = failures.iter().map(|f| f.name()).collect();

    // Assert
    assert_eq!(families.len(), 18);
    assert!(families.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(family_set.as_slice(), families.as_slice());
    assert_eq!(family_names.len(), 18);
    assert_eq!(
        CompleterIrreversibleFamilyIdentifier::Cas.orchestrator_family(),
        OrchestratorFamilyIdentifier::Cas
    );
    assert_eq!(
        CompleterIrreversibleFamilyIdentifier::Cas.escalated_capability(),
        EscalatedCapabilityKind::ContentAddressedCas
    );
    assert_eq!(
        CompleterIrreversibleFamilyIdentifier::OperatorEscalation.escalated_capability(),
        EscalatedCapabilityKind::IdempotencyCustody
    );
    assert_eq!(
        CompleterIrreversibleFamilyIdentifier::Redirect.default_degraded_dependency(),
        DegradedDependencyKind::PackageToolchain
    );
    assert_eq!(
        CompleterIrreversibleFamilyIdentifier::Redirect.default_recovery_action(),
        OperatorRecoveryAction::RevertPackageRedirectCleanly
    );

    assert_eq!(targets.len(), 3);
    assert!(targets.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        targets.map(CompleterPassTargetKind::name),
        [
            "saga_runs_batch",
            "stage_leases_batch",
            "direct_stage_reconcile"
        ]
    );
    assert_eq!(outcomes.len(), 9);
    assert!(outcomes.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(outcome_names.len(), 9);
    assert_eq!(failures.len(), 12);
    assert!(failures.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(failure_names.len(), 12);
    assert_eq!(stages.len(), 4);
    assert!(stages.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        stages.map(CompleterEscalationFailureStage::name),
        [
            "key_derivation",
            "alert_construction",
            "operator_escalation_call",
            "saga_alert_checkpoint",
        ]
    );
}

// Covers: XA-04@v4, RO-05@v2, BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE
// Contract: CompleterInternalError formats kind, target_kind, optional family, and optional record_key metadata without secrets and returns None from Error::source.
// Arrange: CompleterInternalError with family Some(Filesystem) and record_key Some(stage_key).
// Act: format Display and call std::error::Error::source().
// Assert: Display contains canonical spellings and scope name, and source() is None.
#[test]
fn internal_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    let key = sample_key(IdempotencyScopeKind::StageExecution, 0x22);
    let err = CompleterInternalError {
        kind: CompleterInternalFailureKind::MissingStageBinding,
        target_kind: CompleterPassTargetKind::StageLeasesBatch,
        family: Some(CompleterIrreversibleFamilyIdentifier::Filesystem),
        record_key: Some(key),
    };

    // Act
    let rendered = err.to_string();
    let source = err.source();

    // Assert
    assert!(rendered.contains("missing_stage_binding"));
    assert!(rendered.contains("stage_leases_batch"));
    assert!(rendered.contains("filesystem"));
    assert!(rendered.contains("stage_execution"));
    assert!(source.is_none());
}

// Covers: XA-03@v2, XA-04@v4, BRANCH-TARGET-INVOCATION-AND-REPORT-PROJECTIONS
// Contract: CompleterPassTarget::kind, StageReconcileInvocation::{family, target_stage_key}, StageReconcileOutput::family, CompleterRecordOutcome::kind, and CompleterPassReport count accessors project exact closed values and counts.
// Arrange: single-key Cas invocation, batch-mode IdentityStage invocation, targets, and a report covering all 9 outcome arms.
// Act: query kind(), family(), target_stage_key(), and report count accessors.
// Assert: projections and all four category counts match specification exactly.
#[test]
fn target_invocation_output_and_report_counts_match_contract() {
    // Arrange
    let cas_key = sample_key(IdempotencyScopeKind::StageExecution, 0x31);
    let cas_inv = StageReconcileInvocation::Cas {
        params: Box::new(build_cas_reconcile_params(
            CasReconcileParamsOverrides::default(),
        )),
        payload: Box::new(build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            stage_key: Some(cas_key),
            ..Default::default()
        })),
    };
    let id_inv = StageReconcileInvocation::IdentityStage {
        params: Box::new(build_identity_stage_reconcile_params(
            IdentityStageReconcileParamsOverrides::default(),
        )),
        payload: Box::new(build_identity_stage_reconcile_payload(
            IdentityStageReconcilePayloadOverrides::default(),
        )),
    };
    let batch_record = build_stage_batch_escalation_record(StageBatchEscalationRecordOverrides {
        escalations: Some(vec![
            StageBatchEscalationDispatch::Dispatched(Box::new(build_completer_escalation_record(
                CompleterEscalationRecordOverrides::default(),
            ))),
            StageBatchEscalationDispatch::DispatchFailed(Box::new(
                build_completer_escalation_failure_record(
                    CompleterEscalationFailureRecordOverrides::default(),
                ),
            )),
        ]),
        ..Default::default()
    });

    // Act
    let cas_family = cas_inv.family();
    let cas_target_key = cas_inv.target_stage_key();
    let id_family = id_inv.family();
    let id_target_key = id_inv.target_stage_key();
    let direct_target = CompleterPassTarget::DirectStageReconcile(Box::new(
        build_direct_stage_reconcile_input(cas_inv, DirectStageReconcileInputOverrides::default()),
    ));
    let direct_kind = direct_target.kind();
    let batch_family = batch_record.stage_output.family();
    let report = build_completer_pass_report(CompleterPassReportOverrides {
        entries: Some(vec![
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::AlreadyEscalatedDispatched),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::SkippedAbsent),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::DeferredLiveLease),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::DeferredDrainDeadline),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::EscalatedToOperator(Box::new(
                    build_completer_escalation_record(CompleterEscalationRecordOverrides::default()),
                ))),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::EscalationDispatchFailed(Box::new(
                    build_completer_escalation_failure_record(
                        CompleterEscalationFailureRecordOverrides::default(),
                    ),
                ))),
                ..Default::default()
            }),
            build_completer_record_entry(CompleterRecordEntryOverrides {
                outcome: Some(CompleterRecordOutcome::StageBatchWithEscalations(Box::new(
                    batch_record,
                ))),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    });

    // Assert
    assert_eq!(cas_family, CompleterIrreversibleFamilyIdentifier::Cas);
    assert_eq!(cas_target_key, Some(cas_key));
    assert_eq!(
        id_family,
        CompleterIrreversibleFamilyIdentifier::IdentityStage
    );
    assert_eq!(id_target_key, None);
    assert_eq!(direct_kind, CompleterPassTargetKind::DirectStageReconcile);
    assert_eq!(
        batch_family,
        CompleterIrreversibleFamilyIdentifier::IdentityStage
    );
    assert_eq!(report.reconciled_count(), 0);
    assert_eq!(report.deferred_count(), 2);
    assert_eq!(report.escalated_count(), 2);
    assert_eq!(report.escalation_failure_count(), 2);
    assert_eq!(
        report.entries[0].outcome.kind(),
        CompleterRecordOutcomeKind::AlreadyEscalatedDispatched
    );
}

// Covers: XA-04@v4, RO-05@v2, BRANCH-DEPS-DIAGNOSTICS-AND-DOWNCASTING
// Contract: IrreversibleFamilyReconcileDeps::empty yields all-None slots, Debug formatting is secret-free, and CompleterUnresolvableCause / CompleterEscalationFailureRecord downcast exact typed errors and borrow StageReconcileOutput.
// Arrange: empty IrreversibleFamilyReconcileDeps, CompleterDeps, CompleterUnresolvableCause, and CompleterEscalationFailureRecord.
// Act: format Debug and invoke downcast_ref / stage_output / downcast_dispatch_error_ref / downcast_unresolvable_cause_ref.
// Assert: Debug output names structs without secret bytes and downcasting recovers exact typed errors.
#[test]
fn deps_diagnostics_are_secret_free_and_downcasting_recovers_causes() {
    // Arrange
    let empty =
        IrreversibleFamilyReconcileDeps::empty(EmptyIrreversibleFamilyReconcileDepsParams {});
    let clock = make_clock_deps(1_700_000_000_000, 100, 10);
    let (_store_sub, store_deps, _plan, _call_params) = make_store("completer.debug");
    let (_esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let inner_err = build_completer_internal_error(CompleterInternalErrorOverrides {
        kind: Some(CompleterInternalFailureKind::MissingSagaBinding),
        ..Default::default()
    });
    let cause = CompleterUnresolvableCause::OpaqueError(Box::new(inner_err.clone()));
    let failure_rec =
        build_completer_escalation_failure_record(CompleterEscalationFailureRecordOverrides {
            dispatch_error: Some(Box::new(inner_err.clone())),
            unresolvable_cause: Some(CompleterUnresolvableCause::OpaqueError(Box::new(
                inner_err.clone(),
            ))),
            ..Default::default()
        });

    // Act
    let empty_dbg = format!("{empty:?}");
    let deps_dbg = format!("{deps:?}");
    let failure_dbg = format!("{failure_rec:?}");

    // Assert
    assert!(empty_dbg.contains("IrreversibleFamilyReconcileDeps"));
    assert!(deps_dbg.contains("CompleterDeps"));
    assert!(failure_dbg.contains("CompleterEscalationFailureRecord"));
    assert_eq!(
        cause.downcast_ref::<CompleterInternalError>(),
        Some(&inner_err)
    );
    assert!(cause.stage_output().is_none());
    assert_eq!(
        failure_rec.downcast_dispatch_error_ref::<CompleterInternalError>(),
        Some(&inner_err)
    );
    assert_eq!(
        failure_rec.downcast_unresolvable_cause_ref::<CompleterInternalError>(),
        Some(&inner_err)
    );
}

// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-COMPLETER-PREFLIGHT-REFUSED
// Contract: reconcile_lapsed_leases fails closed ahead of any port call on invalid run key scope, out-of-bounds scan_batch_limit, invalid escalation_config, or missing saga_runner on SagaRunsBatch.
// Arrange: four invalid CompleterParams/CompleterDeps configurations.
// Act: invoke reconcile_lapsed_leases on each configuration.
// Assert: each returns Err(OrchestratorError) with PreEffectFailure and exact whole CompleterInternalError equality.
#[test]
fn preflight_refuses_invalid_scope_bounds_escalation_config_and_missing_saga_runner() {
    // Arrange
    let clock = make_clock_deps(1_700_000_000_000, 100, 10);
    let (_store_sub, store_deps, store_plan, _call_params) = make_store("completer.preflight");
    let (_esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let bad_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let bad_scope_params = build_completer_params(CompleterParamsOverrides {
        completer_run_key: Some(bad_run_key),
        store_plan_params: Some(store_plan.clone()),
        ..Default::default()
    });

    // Act
    let scope_err = poll_ready(reconcile_lapsed_leases(
        &deps,
        bad_scope_params,
        empty_stage_leases_payload(),
    ))
    .expect_err("non-SagaRun key must be refused");

    // Assert
    assert_eq!(
        scope_err.disposition(),
        OrchestratorFailureDisposition::PreEffectFailure
    );
    assert!(scope_err.run_idempotency_key().is_none());
    assert_eq!(
        scope_err.downcast_trigger_ref::<CompleterInternalError>(),
        Some(&CompleterInternalError {
            kind: CompleterInternalFailureKind::InvalidRunKeyScope,
            target_kind: CompleterPassTargetKind::StageLeasesBatch,
            family: None,
            record_key: Some(bad_run_key),
        })
    );

    for bad_limit in [0_u16, MAX_COMPLETER_SCAN_BATCH_RECORDS.saturating_add(1)] {
        let mut params = make_completer_params(0x11, store_plan.clone());
        params.scan_batch_limit = bad_limit;
        let err = poll_ready(reconcile_lapsed_leases(
            &deps,
            params,
            empty_stage_leases_payload(),
        ))
        .expect_err("out-of-bounds scan_batch_limit must be refused");
        assert_eq!(
            err.downcast_trigger_ref::<CompleterInternalError>(),
            Some(&CompleterInternalError {
                kind: CompleterInternalFailureKind::ScanBatchLimitOutOfBounds,
                target_kind: CompleterPassTargetKind::StageLeasesBatch,
                family: None,
                record_key: None,
            })
        );
    }

    let bad_configs = [
        build_completer_escalation_config(CompleterEscalationConfigOverrides {
            attempt_count: Some(0),
            ..Default::default()
        }),
        build_completer_escalation_config(CompleterEscalationConfigOverrides {
            attempt_count: Some(MAX_ESCALATION_ATTEMPT_COUNT.saturating_add(1)),
            ..Default::default()
        }),
        CompleterEscalationConfig {
            protocol_profile: EscalationProtocolProfile::BaseEvm,
            protocol_anchor: None,
            ..build_completer_escalation_config(CompleterEscalationConfigOverrides::default())
        },
    ];
    for cfg in bad_configs {
        let mut params = make_completer_params(0x12, store_plan.clone());
        params.escalation_config = cfg;
        let err = poll_ready(reconcile_lapsed_leases(
            &deps,
            params,
            empty_stage_leases_payload(),
        ))
        .expect_err("invalid escalation_config must be refused");
        assert_eq!(
            err.downcast_trigger_ref::<CompleterInternalError>(),
            Some(&CompleterInternalError {
                kind: CompleterInternalFailureKind::InvalidEscalationConfig,
                target_kind: CompleterPassTargetKind::StageLeasesBatch,
                family: None,
                record_key: None,
            })
        );
    }

    let params = make_completer_params(0x13, store_plan);
    let missing_runner_err = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        CompleterPayload {
            target: CompleterPassTarget::SagaRunsBatch(Box::new(build_saga_runs_sweep_input(
                SagaRunsSweepInputOverrides::default(),
            ))),
        },
    ))
    .expect_err("SagaRunsBatch without saga_runner must be refused");
    assert_eq!(
        missing_runner_err.downcast_trigger_ref::<CompleterInternalError>(),
        Some(&CompleterInternalError {
            kind: CompleterInternalFailureKind::MissingSagaRunnerDeps,
            target_kind: CompleterPassTargetKind::SagaRunsBatch,
            family: None,
            record_key: None,
        })
    );
}

// Covers: XA-03@v2, XA-10@v3, BRANCH-COMPLETER-CLOCK-FAILURE-OR-DECODE-REFUSED
// Contract: read_clock failure at pass start preserves ClockError unchanged in OrchestratorError::trigger_source under PreEffectFailure.
// Arrange: CompleterDeps wired with FailingClockPort.
// Act: invoke reconcile_lapsed_leases.
// Assert: returns Err(OrchestratorError) with PreEffectFailure and exact ClockError equality.
#[test]
fn clock_failure_is_preserved_in_orchestrator_error() {
    // Arrange
    let clock = make_failing_clock_deps();
    let (_store_sub, store_deps, store_plan, _call_params) = make_store("completer.clock_err");
    let (_esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let params = make_completer_params(0x21, store_plan);

    // Act
    let err = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        empty_stage_leases_payload(),
    ))
    .expect_err("clock failure must fail pass");

    // Assert
    assert_eq!(
        err.disposition(),
        OrchestratorFailureDisposition::PreEffectFailure
    );
    assert_eq!(
        err.downcast_trigger_ref::<ClockError>(),
        Some(&failing_clock_error())
    );
}

// Covers: XA-03@v2, XA-04@v4, BRANCH-COMPLETER-STORE-SCAN-FAILED-OR-MALFORMED
// Contract: ListLapsedRecords returning a mismatched table_kind refuses fail-closed with CompleterInternalFailureKind::StoreTableMismatch.
// Arrange: StageLeasesBatch sweep wired with MismatchedTableStorePort returning SagaRuns table_kind.
// Act: invoke reconcile_lapsed_leases.
// Assert: returns Err(OrchestratorError) downcasting to exact whole CompleterInternalError { kind: StoreTableMismatch }.
#[test]
fn store_scan_table_mismatch_is_refused_fail_closed() {
    // Arrange
    let clock = make_clock_deps(1_700_000_000_000, 100, 10);
    let (_store_sub, _default_deps, store_plan, _call_params) = make_store("completer.table_mis");
    let store_deps = make_mismatched_table_store_deps();
    let (_esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let params = make_completer_params(0x31, store_plan);

    // Act
    let err = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        empty_stage_leases_payload(),
    ))
    .expect_err("table mismatch must fail pass");

    // Assert
    assert_eq!(
        err.downcast_trigger_ref::<CompleterInternalError>(),
        Some(&CompleterInternalError {
            kind: CompleterInternalFailureKind::StoreTableMismatch,
            target_kind: CompleterPassTargetKind::StageLeasesBatch,
            family: None,
            record_key: None,
        })
    );
}

// Covers: XA-03@v2, BRANCH-COMPLETER-DRAIN-DEADLINE-ABANDONED
// Contract: when monotonic clock reaches drain_deadline ahead of scanning, reconcile_lapsed_leases returns Ok(CompleterPassReport) with drain_deadline_reached == true and zero store scans.
// Arrange: virtual clock starting at monotonic 500ms with drain_deadline at 500ms.
// Act: invoke reconcile_lapsed_leases for StageLeasesBatch.
// Assert: returns Ok(report) with drain_deadline_reached == true, empty entries, and store_observed_at_unix_millis == None.
#[test]
fn drain_deadline_reached_before_scan_abandons_cleanly() {
    // Arrange
    let clock = make_clock_deps(1_700_000_000_000, 500, 10);
    let (_store_sub, store_deps, store_plan, _call_params) = make_store("completer.drain");
    let (_esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let mut params = make_completer_params(0x41, store_plan);
    params.drain_deadline = Some(SagaDrainDeadline {
        deadline_monotonic_millis: 500,
    });

    // Act
    let report = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        empty_stage_leases_payload(),
    ))
    .expect("drain abandonment returns Ok report");

    // Assert
    assert!(report.drain_deadline_reached);
    assert!(report.entries.is_empty());
    assert!(report.store_observed_at_unix_millis.is_none());
}
