//! Stateful integration unit tests covering saga-run convergence, saga-run escalation, stage-lease dispatch/settlement/deferral, stage-lease escalation, and escalation dispatch failures in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use cas_port::reconcile::{
    CasReconcileParamsOverrides, CasReconcilePayloadOverrides, build_cas_reconcile_params,
    build_cas_reconcile_payload,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStorePlanParams,
    InitialSagaRunProgressParams, NamespacedSagaRunKey, NamespacedSagaRunKeyConstructorParams,
    SagaEscalationState, SagaOperatorAlertState, SagaRunProgressRecord,
    ValidSagaLifecycleAndEscalation,
};
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStorePayload,
    SagaCheckpointTransition,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use operator_escalation_port::call::OperatorEscalationCallDeps;
use operator_escalation_port::declaration::{
    EscalatedCapabilityKind, EscalatedDurableJobState, OperatorEscalationIncidentKind,
};
use operator_escalation_port::error::OperatorEscalationError;

use crate::fold::{FoldedPlanOverrides, build_folded_plan};
use crate::saga_runner::{
    SagaCustodyConfig, SagaRunnerDeps, SagaRunnerDepsOverrides, SagaRunnerParamsOverrides,
    build_saga_runner_deps, build_saga_runner_params,
};

use super::interface::{
    CompleterEscalationFailureStage, CompleterInternalError, CompleterInternalFailureKind,
    CompleterIrreversibleFamilyIdentifier, CompleterPassTarget, CompleterPassTargetKind,
    CompleterPayload, CompleterRecordOutcome, CompleterRecordOutcomeKind, StageReconcileInvocation,
};
use super::mock::{
    CompleterDepsOverrides, DirectStageReconcileInputOverrides,
    LapsedSagaReconcileBindingOverrides, SagaRunsSweepInputOverrides, build_completer_deps,
    build_direct_stage_reconcile_input, build_lapsed_saga_reconcile_binding,
    build_saga_runs_sweep_input,
};
use super::reconcile_lapsed_leases;
use super::test_fixtures::{
    empty_stage_leases_payload, initial_token, inspect_escalation_count, make_clock_deps,
    make_completer_params, make_escalation_deps, make_store, poll_ready, sample_fingerprint,
    sample_key,
};

fn seed_saga_run(
    store_deps: &idempotency_store_port::call::IdempotencyStoreCallDeps,
    store_call_params: IdempotencyStoreCallParams,
    store_plan: &IdempotencyStorePlanParams,
    run_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    lifecycle_and_escalation: ValidSagaLifecycleAndEscalation,
) {
    let ns_key = NamespacedSagaRunKey::try_new(NamespacedSagaRunKeyConstructorParams {
        namespace: store_plan.namespace().clone(),
        run_key,
    })
    .expect("valid namespaced saga run key");
    let record = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: ns_key,
        fencing_token: initial_token(),
        lifecycle_and_escalation,
    });
    let stage_count = u16::try_from(record.compensable_stages().len()).unwrap_or(u16::MAX);
    let record_version = record.record_version();
    let payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: 1_700_000_000_000,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version,
            compensable_stage_count: stage_count,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version,
                compensable_stage_count: stage_count,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(record)),
            })),
        },
    };
    let _ = poll_ready(call_idempotency_store(
        store_deps,
        store_call_params,
        payload,
    ))
    .expect("initial saga grant must succeed");
}

// Covers: XA-03@v2, XA-04@v4, BRANCH-COMPLETER-SAGA-RUN-CONVERGED-OR-ALREADY-DISPATCHED
// Contract: SagaRunsBatch skips AlertDispatched runs as AlreadyEscalatedDispatched without duplicating alerts, and converges lapsed ExecutingForward runs via run_saga(ReconcileLapsed).
// Arrange: two lapsed SagaRun records in IdempotencyStorePortSubstitute: one AlertDispatched and one ExecutingForward with a valid binding.
// Act: advance store clock past lease expiry and run reconcile_lapsed_leases(SagaRunsBatch).
// Assert: AlertDispatched entry yields AlreadyEscalatedDispatched, ExecutingForward yields SagaConverged, and operator escalation receives zero alerts.
#[test]
fn saga_runs_batch_converges_lapsed_run_and_skips_already_dispatched() {
    // Arrange
    let clock = make_clock_deps(1_700_000_020_000, 1_000, 50);
    let (store_sub, store_deps, store_plan, store_call_params) =
        make_store("completer.saga_converge");
    let (esc_sub, esc_deps) = make_escalation_deps();

    let dispatched_key = sample_key(IdempotencyScopeKind::SagaRun, 0x10);
    let active_key = sample_key(IdempotencyScopeKind::SagaRun, 0x20);
    seed_saga_run(
        &store_deps,
        store_call_params.clone(),
        &store_plan,
        dispatched_key,
        ValidSagaLifecycleAndEscalation::EscalatedUnresolvable {
            alert_state: SagaOperatorAlertState::AlertDispatched,
        },
    );
    seed_saga_run(
        &store_deps,
        store_call_params.clone(),
        &store_plan,
        active_key,
        ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    );
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 20_000,
            },
            AdvanceSubstituteClockPayload {},
        )
        .expect("advance store clock");

    let runner_deps: SagaRunnerDeps<'_> = build_saga_runner_deps(
        &clock,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides {
            saga_runner: Some(Some(&runner_deps)),
            ..Default::default()
        },
    );

    let folded = build_folded_plan(FoldedPlanOverrides::default());
    let runner_params = build_saga_runner_params(
        &folded,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(active_key),
            saga_custody: Some(Some(SagaCustodyConfig {
                store_identifier: store_call_params.identifier,
                store_plan_params: store_plan.clone(),
                record_version: SettlementOutcomeRecordVersion::V1,
            })),
            ..Default::default()
        },
    );
    let mut bindings = BTreeMap::new();
    bindings.insert(
        active_key,
        build_lapsed_saga_reconcile_binding(
            runner_params,
            LapsedSagaReconcileBindingOverrides::default(),
        ),
    );
    let params = make_completer_params(0x51, store_plan);

    // Act
    let report = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        CompleterPayload {
            target: CompleterPassTarget::SagaRunsBatch(Box::new(build_saga_runs_sweep_input(
                SagaRunsSweepInputOverrides {
                    saga_bindings: Some(bindings),
                    ..Default::default()
                },
            ))),
        },
    ))
    .expect("saga runs batch must succeed");

    // Assert
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.reconciled_count(), 1);
    assert_eq!(report.escalated_count(), 0);
    assert!(report.entries.iter().any(|e| {
        e.record_key == dispatched_key
            && e.outcome.kind() == CompleterRecordOutcomeKind::AlreadyEscalatedDispatched
    }));
    assert!(report.entries.iter().any(|e| {
        e.record_key == active_key && e.outcome.kind() == CompleterRecordOutcomeKind::SagaConverged
    }));
    assert_eq!(inspect_escalation_count(&esc_sub), 0);
}

// Covers: XA-04@v4, RO-05@v2, BRANCH-COMPLETER-SAGA-RUN-ESCALATED-TO-OPERATOR
// Contract: an unsettled SagaRun lacking a binding in saga_bindings is escalated via call_operator_escalation and checkpointed to AlertDispatched.
// Arrange: one lapsed ExecutingForward SagaRun with empty saga_bindings.
// Act: invoke reconcile_lapsed_leases(SagaRunsBatch).
// Assert: entry yields EscalatedToOperator with saga_alert_checkpointed == true and exact whole MissingSagaBinding error.
#[test]
fn saga_run_without_binding_escalates_and_checkpoints_alert_dispatched() {
    // Arrange
    let clock = make_clock_deps(1_700_000_020_000, 1_000, 50);
    let (store_sub, store_deps, store_plan, store_call_params) =
        make_store("completer.saga_escalate");
    let (esc_sub, esc_deps) = make_escalation_deps();

    let missing_key = sample_key(IdempotencyScopeKind::SagaRun, 0x33);
    seed_saga_run(
        &store_deps,
        store_call_params,
        &store_plan,
        missing_key,
        ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    );
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 20_000,
            },
            AdvanceSubstituteClockPayload {},
        )
        .expect("advance store clock");

    let runner_deps: SagaRunnerDeps<'_> = build_saga_runner_deps(
        &clock,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides {
            saga_runner: Some(Some(&runner_deps)),
            ..Default::default()
        },
    );
    let params = make_completer_params(0x52, store_plan);

    // Act
    let report = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        CompleterPayload {
            target: CompleterPassTarget::SagaRunsBatch(Box::new(build_saga_runs_sweep_input(
                SagaRunsSweepInputOverrides::default(),
            ))),
        },
    ))
    .expect("pass must succeed with per-record escalation");

    // Assert
    assert_eq!(report.escalated_count(), 1);
    assert_eq!(report.entries.len(), 1);
    match &report.entries[0].outcome {
        CompleterRecordOutcome::EscalatedToOperator(rec) => {
            assert_eq!(
                rec.incident_kind,
                OperatorEscalationIncidentKind::UnresolvableLease
            );
            assert_eq!(
                rec.durable_job_state,
                EscalatedDurableJobState::LapsedInFlightUnresolvable
            );
            assert!(rec.saga_alert_checkpointed);
            assert_eq!(
                rec.unresolvable_cause
                    .downcast_ref::<CompleterInternalError>(),
                Some(&CompleterInternalError {
                    kind: CompleterInternalFailureKind::MissingSagaBinding,
                    target_kind: CompleterPassTargetKind::SagaRunsBatch,
                    family: None,
                    record_key: Some(missing_key),
                })
            );
        }
        other @ CompleterRecordOutcome::SagaConverged(_)
        | other @ CompleterRecordOutcome::StageReconciled(_)
        | other @ CompleterRecordOutcome::StageBatchWithEscalations(_)
        | other @ CompleterRecordOutcome::AlreadyEscalatedDispatched
        | other @ CompleterRecordOutcome::DeferredLiveLease
        | other @ CompleterRecordOutcome::SkippedAbsent
        | other @ CompleterRecordOutcome::DeferredDrainDeadline
        | other @ CompleterRecordOutcome::EscalationDispatchFailed(_) => {
            panic!("expected EscalatedToOperator, got {other:?}")
        }
    }
    assert_eq!(inspect_escalation_count(&esc_sub), 1);
}

// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-COMPLETER-STAGE-LEASE-UNRESOLVABLE-ESCALATED
// Contract: DirectStageReconcile with missing stage reconciler collaborator escalates via call_operator_escalation preserving MissingStageReconcilerDeps.
// Arrange: DirectStageReconcile targeting Cas with empty stage_reconcilers.
// Act: invoke reconcile_lapsed_leases(DirectStageReconcile).
// Assert: returns Ok(report) with EscalatedToOperator for ContentAddressedCas and exact whole MissingStageReconcilerDeps error.
#[test]
fn direct_stage_missing_reconciler_deps_escalates_to_operator() {
    // Arrange
    let clock = make_clock_deps(1_700_000_020_000, 1_000, 50);
    let (_store_sub, store_deps, store_plan, _store_call_params) =
        make_store("completer.direct_missing");
    let (esc_sub, esc_deps) = make_escalation_deps();
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides::default(),
    );
    let stage_key = sample_key(IdempotencyScopeKind::StageExecution, 0x44);
    let cas_inv = StageReconcileInvocation::Cas {
        params: Box::new(build_cas_reconcile_params(
            CasReconcileParamsOverrides::default(),
        )),
        payload: Box::new(build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        })),
    };
    let direct = build_direct_stage_reconcile_input(
        cas_inv,
        DirectStageReconcileInputOverrides {
            fallback_stage_key: Some(stage_key),
            fallback_fencing_token: Some(FencingToken::initial()),
            fallback_input_fingerprint: Some(sample_fingerprint(0x44)),
            ..Default::default()
        },
    );
    let params = make_completer_params(0x53, store_plan);

    // Act
    let report = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        CompleterPayload {
            target: CompleterPassTarget::DirectStageReconcile(Box::new(direct)),
        },
    ))
    .expect("direct stage escalation returns Ok report");

    // Assert
    assert_eq!(
        report.table_kind,
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(report.escalated_count(), 1);
    assert_eq!(
        report.entries[0].family,
        Some(CompleterIrreversibleFamilyIdentifier::Cas)
    );
    match &report.entries[0].outcome {
        CompleterRecordOutcome::EscalatedToOperator(rec) => {
            assert_eq!(
                rec.failed_capability,
                EscalatedCapabilityKind::ContentAddressedCas
            );
            assert!(!rec.saga_alert_checkpointed);
            assert_eq!(
                rec.unresolvable_cause
                    .downcast_ref::<CompleterInternalError>(),
                Some(&CompleterInternalError {
                    kind: CompleterInternalFailureKind::MissingStageReconcilerDeps,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: Some(CompleterIrreversibleFamilyIdentifier::Cas),
                    record_key: Some(stage_key),
                })
            );
        }
        other @ CompleterRecordOutcome::SagaConverged(_)
        | other @ CompleterRecordOutcome::StageReconciled(_)
        | other @ CompleterRecordOutcome::StageBatchWithEscalations(_)
        | other @ CompleterRecordOutcome::AlreadyEscalatedDispatched
        | other @ CompleterRecordOutcome::DeferredLiveLease
        | other @ CompleterRecordOutcome::SkippedAbsent
        | other @ CompleterRecordOutcome::DeferredDrainDeadline
        | other @ CompleterRecordOutcome::EscalationDispatchFailed(_) => {
            panic!("expected EscalatedToOperator, got {other:?}")
        }
    }
    assert_eq!(inspect_escalation_count(&esc_sub), 1);
}

// Covers: XA-04@v4, RO-05@v2, BRANCH-COMPLETER-ESCALATION-DISPATCH-FAILED
// Contract: when operator_escalation has no wired member handle, escalation failure preserves both dispatch_error (OperatorEscalationError) and unresolvable_cause (MissingStageReconcilerDeps).
// Arrange: DirectStageReconcile with empty stage_reconcilers and empty OperatorEscalationCallDeps.
// Act: invoke reconcile_lapsed_leases.
// Assert: returns Ok(report) with EscalationDispatchFailed at OperatorEscalationCall stage preserving both errors for downcasting.
#[test]
fn escalation_dispatch_failure_preserves_both_errors() {
    // Arrange
    let clock = make_clock_deps(1_700_000_020_000, 1_000, 50);
    let (_store_sub, store_deps, store_plan, _store_call_params) = make_store("completer.esc_fail");
    let empty_esc_deps = OperatorEscalationCallDeps {
        members: BTreeMap::new(),
    };
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &empty_esc_deps,
        CompleterDepsOverrides::default(),
    );
    let stage_key = sample_key(IdempotencyScopeKind::StageExecution, 0x55);
    let cas_inv = StageReconcileInvocation::Cas {
        params: Box::new(build_cas_reconcile_params(
            CasReconcileParamsOverrides::default(),
        )),
        payload: Box::new(build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        })),
    };
    let direct = build_direct_stage_reconcile_input(
        cas_inv,
        DirectStageReconcileInputOverrides {
            fallback_stage_key: Some(stage_key),
            fallback_fencing_token: Some(FencingToken::initial()),
            fallback_input_fingerprint: Some(sample_fingerprint(0x55)),
            ..Default::default()
        },
    );
    let params = make_completer_params(0x54, store_plan);

    // Act
    let report = poll_ready(reconcile_lapsed_leases(
        &deps,
        params,
        CompleterPayload {
            target: CompleterPassTarget::DirectStageReconcile(Box::new(direct)),
        },
    ))
    .expect("escalation dispatch failure accumulates in report");

    // Assert
    assert_eq!(report.escalation_failure_count(), 1);
    match &report.entries[0].outcome {
        CompleterRecordOutcome::EscalationDispatchFailed(fail) => {
            assert_eq!(
                fail.failure_stage,
                CompleterEscalationFailureStage::OperatorEscalationCall
            );
            assert!(fail.escalation_receipt.is_none());
            assert!(
                fail.downcast_dispatch_error_ref::<OperatorEscalationError>()
                    .is_some()
            );
            assert_eq!(
                fail.downcast_unresolvable_cause_ref::<CompleterInternalError>(),
                Some(&CompleterInternalError {
                    kind: CompleterInternalFailureKind::MissingStageReconcilerDeps,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: Some(CompleterIrreversibleFamilyIdentifier::Cas),
                    record_key: Some(stage_key),
                })
            );
        }
        other @ CompleterRecordOutcome::SagaConverged(_)
        | other @ CompleterRecordOutcome::StageReconciled(_)
        | other @ CompleterRecordOutcome::StageBatchWithEscalations(_)
        | other @ CompleterRecordOutcome::AlreadyEscalatedDispatched
        | other @ CompleterRecordOutcome::DeferredLiveLease
        | other @ CompleterRecordOutcome::SkippedAbsent
        | other @ CompleterRecordOutcome::DeferredDrainDeadline
        | other @ CompleterRecordOutcome::EscalatedToOperator(_) => {
            panic!("expected EscalationDispatchFailed, got {other:?}")
        }
    }
}

// Covers: XA-03@v2, BRANCH-COMPLETER-STAGE-LEASE-DISPATCHED-AND-SETTLED-OR-DEFERRED
// Contract: StageLeasesBatch with zero lapsed records completes cleanly with wall-clock timestamps and zero false escalations, and DirectStageReconcile dispatching an absent record maps RecordNotFound to SkippedAbsent.
// Arrange: empty StageLeasesBatch and DirectStageReconcile targeting Cas backed by IdempotencyStorePortSubstitute with no seeded record.
// Act: invoke reconcile_lapsed_leases for both targets.
// Assert: empty batch succeeds with 0 entries; direct Cas on absent record yields SkippedAbsent with 0 escalations.
#[test]
fn stage_leases_empty_batch_and_absent_direct_stage_skip_without_escalation() {
    // Arrange
    let clock = make_clock_deps(1_700_000_020_000, 1_000, 50);
    let (_store_sub, store_deps, store_plan, _store_call_params) =
        make_store("completer.stage_absent");
    let (esc_sub, esc_deps) = make_escalation_deps();

    let cas_deps = cas_port::reconcile::CasReconcileDeps {
        store_call_deps: store_deps.clone(),
        cas_members: BTreeMap::from([(
            cas_port::declaration::CasIdentifier::ALL[0],
            cas_port::reconcile::CasReconcileRegisteredMember {
                declaration: cas_port::declaration::build_cas_member_declaration(Default::default()),
                port: std::sync::Arc::new(cas_port::port_substitute::build_cas_port_substitute(
                    Default::default(),
                )),
            },
        )]),
    };
    let deps = build_completer_deps(
        &clock,
        &store_deps,
        &esc_deps,
        CompleterDepsOverrides {
            stage_reconcilers: Some(super::mock::build_irreversible_family_reconcile_deps(
                super::mock::IrreversibleFamilyReconcileDepsOverrides {
                    cas: Some(Some(&cas_deps)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let stage_key = sample_key(IdempotencyScopeKind::StageExecution, 0x62);
    let cas_inv = StageReconcileInvocation::Cas {
        params: Box::new(build_cas_reconcile_params(CasReconcileParamsOverrides {
            store_plan_params: Some(store_plan.clone()),
            ..Default::default()
        })),
        payload: Box::new(build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            run_key: Some(sample_key(IdempotencyScopeKind::SagaRun, 0x62)),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(1_700_000_020_000),
            ..Default::default()
        })),
    };
    let direct = build_direct_stage_reconcile_input(
        cas_inv,
        DirectStageReconcileInputOverrides {
            fallback_stage_key: Some(stage_key),
            ..Default::default()
        },
    );

    // Act
    let empty_report = poll_ready(reconcile_lapsed_leases(
        &deps,
        make_completer_params(0x61, store_plan.clone()),
        empty_stage_leases_payload(),
    ))
    .expect("empty stage leases batch must succeed");
    let direct_report = poll_ready(reconcile_lapsed_leases(
        &deps,
        make_completer_params(0x63, store_plan),
        CompleterPayload {
            target: CompleterPassTarget::DirectStageReconcile(Box::new(direct)),
        },
    ))
    .expect("absent Cas stage returns Ok report");

    // Assert
    assert!(empty_report.entries.is_empty());
    assert!(empty_report.completed_at_unix_millis >= empty_report.started_at_unix_millis);
    assert_eq!(direct_report.entries.len(), 1);
    assert_eq!(
        direct_report.entries[0].outcome.kind(),
        CompleterRecordOutcomeKind::SkippedAbsent
    );
    assert_eq!(direct_report.escalated_count(), 0);
    assert_eq!(inspect_escalation_count(&esc_sub), 0);
}
