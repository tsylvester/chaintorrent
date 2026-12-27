//! Unit tests for `run_saga` `ReconcileLapsed` branches (reclaim failure/escalated, already settled, compensation convergence/escalation, and finalization convergence/failure) for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecordOverrides,
    SagaStageProgressEntryOverrides, SagaStageProgressState, build_saga_run_progress_record,
    build_saga_stage_progress_entry,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalDetail, RecordNotFoundContextOverrides,
    build_idempotency_store_error, build_record_not_found_context,
};
use idempotency_store_port::port::SagaCheckpointTransition;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
};

use crate::error::{
    CompensationStageFailureParamsOverrides, OrchestratorErrorConstructorParamsOverrides,
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, OrchestratorRecoveryAction,
    StageFailureContextOverrides, build_compensation_stage_failure, build_orchestrator_error,
    build_stage_failure_context,
};

use super::clock_and_custody::{checkpoint_saga_run, derive_stage_child_key};
use super::interface::{
    SagaCompletionStatus, SagaCustodyConfig, SagaExecutionMode, SagaExecutionPhase,
    SagaInternalFailureKind, SagaRunnerInternalError,
};
use super::mock::{
    ReconcileLapsedSagaInputOverrides, SagaRunnerDepsOverrides, SagaRunnerInternalErrorOverrides,
    SagaRunnerParamsOverrides, SagaRunnerPayloadOverrides, build_reconcile_lapsed_saga_input,
    build_saga_runner_deps, build_saga_runner_internal_error, build_saga_runner_params,
    build_saga_runner_payload,
};
use super::run_saga;
use super::test_fixtures::{
    make_clock_deps as shared_clock_deps, make_single_comp_plan, make_store as shared_store,
    poll_ready, sample_key, stage_id, valid_clock_invocation,
};

fn make_clock_deps(initial_wall_unix_millis: u64) -> clock_port::call::CallClockDeps {
    shared_clock_deps(initial_wall_unix_millis, 1_000_u64, 0)
}

fn make_store() -> (
    std::sync::Arc<IdempotencyStorePortSubstitute>,
    IdempotencyStoreCallDeps,
    SagaCustodyConfig,
) {
    shared_store("saga.reconcile.test")
}

fn seed_lapsed_record(
    sub: &IdempotencyStorePortSubstitute,
    store_deps: &IdempotencyStoreCallDeps,
    custody: &SagaCustodyConfig,
    run_key: StageIdempotencyKey,
    lifecycle_state: SagaRunLifecycleState,
    escalation_state: SagaEscalationState,
    stage_state: SagaStageProgressState,
) {
    let tag = run_key.correlation_id()[0];
    let stage_key = sample_key(IdempotencyScopeKind::StageExecution, tag);
    let compensation_key = matches!(
        stage_state,
        SagaStageProgressState::CompensationInFlight
            | SagaStageProgressState::Compensated
            | SagaStageProgressState::CompensationUnresolvable
    )
    .then(|| sample_key(IdempotencyScopeKind::SagaCompensation, tag));
    let finalizer_key = matches!(
        stage_state,
        SagaStageProgressState::FinalizerInFlight | SagaStageProgressState::Finalized
    )
    .then(|| sample_key(IdempotencyScopeKind::SagaFinalizer, tag));
    let entry = build_saga_stage_progress_entry(SagaStageProgressEntryOverrides {
        topological_index: Some(0),
        stage_key: Some(stage_key),
        compensation_key: Some(compensation_key),
        finalizer_key: Some(finalizer_key),
        progress_state: Some(stage_state),
    });
    let record = build_saga_run_progress_record(SagaRunProgressRecordOverrides {
        record_version: Some(custody.record_version),
        namespace: Some(custody.store_plan_params.namespace().clone()),
        run_key: Some(run_key),
        fencing_token: Some(FencingToken::initial()),
        updated_at_unix_millis: Some(1_700_000_100_000_u64),
        lifecycle_state: Some(lifecycle_state),
        escalation_state: Some(escalation_state),
        compensable_stages: Some(vec![entry]),
    });
    assert!(
        poll_ready(checkpoint_saga_run(
            store_deps,
            custody,
            run_key,
            1_700_000_100_000_u64,
            1,
            SagaCheckpointTransition::InitialGrant(Box::new(record)),
        ))
        .is_ok(),
        "seed initial grant"
    );
    sub.advance_virtual_clock(
        AdvanceSubstituteClockParams {
            delta_millis: 10_000_u64,
        },
        AdvanceSubstituteClockPayload {},
    )
    .expect("advance store clock past lease");
}

fn empty_reconcile_payload() -> super::interface::SagaRunnerPayload<'static> {
    build_saga_runner_payload(SagaRunnerPayloadOverrides {
        mode: Some(SagaExecutionMode::ReconcileLapsed(Box::new(
            build_reconcile_lapsed_saga_input(Default::default()),
        ))),
    })
}

/// Covers: XA-03@v2, XA-04@v4, BRANCH-RUN-RECONCILE-LAPSED-RECLAIM-FAILED-OR-ALREADY-ESCALATED, BRANCH-RUN-RECONCILE-LAPSED-ALREADY-SETTLED
/// Contract: `ReconcileLapsed` preserves `RecordNotFound` `IdempotencyStoreError` on missing records, returns `AlreadyEscalatedUnresolvable` on escalated records, and converges idempotently on already-settled records.
/// Arrange: `IdempotencyStorePortSubstitute` seeded with a lapsed `EscalatedUnresolvable` record and a lapsed `Completed` record, plus an unseeded run key.
/// Act: invoke `run_saga` in `ReconcileLapsed` mode for all three run keys.
/// Assert: missing key matches whole `OrchestratorError` and `IdempotencyStoreError`, escalated key matches whole `OrchestratorError` and `SagaRunnerInternalError`, and settled key returns `ConvergedCompleted`.
#[test]
fn reconcile_lapsed_handles_missing_record_already_escalated_and_already_settled() {
    // Arrange
    let (sub, store_deps, custody) = make_store();
    let clock_deps = make_clock_deps(1_700_000_120_000_u64);
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let s1 = stage_id("stage_comp");
    let plan = make_single_comp_plan(&s1);
    let (missing_key, esc_key, settled_key) = (
        sample_key(IdempotencyScopeKind::SagaRun, 0xA1),
        sample_key(IdempotencyScopeKind::SagaRun, 0xA2),
        sample_key(IdempotencyScopeKind::SagaRun, 0xA3),
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        esc_key,
        SagaRunLifecycleState::EscalatedUnresolvable,
        SagaEscalationState::PendingOperatorAlert,
        SagaStageProgressState::CompensationUnresolvable,
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        settled_key,
        SagaRunLifecycleState::Completed,
        SagaEscalationState::Clear,
        SagaStageProgressState::Finalized,
    );

    // Act
    let err_missing = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(missing_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        empty_reconcile_payload(),
    ))
    .expect_err("missing record must fail");
    let err_esc = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(esc_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        empty_reconcile_payload(),
    ))
    .expect_err("already escalated record must return AlreadyEscalatedUnresolvable");
    let out_settled = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(settled_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        empty_reconcile_payload(),
    ))
    .expect("already completed record must converge idempotently");

    // Assert
    let exp_missing_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
        member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::RecordNotFound(Box::new(
                build_record_not_found_context(RecordNotFoundContextOverrides {
                    namespace: Some(custody.store_plan_params.namespace().clone()),
                    stage_key: Some(missing_key),
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                }),
            )),
        )),
        ..Default::default()
    });
    assert_eq!(
        err_missing,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(stage_id("saga_runner")),
                family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
                stage_idempotency_key: Some(None),
            })),
            run_idempotency_key: Some(Some(missing_key)),
            disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
            ..Default::default()
        })
    );
    assert_eq!(
        err_missing.downcast_trigger_ref::<IdempotencyStoreError>(),
        Some(&exp_missing_store)
    );
    let exp_esc_int = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::AlreadyEscalatedUnresolvable),
        phase: Some(SagaExecutionPhase::LapsedReconciliation),
        stage_id: Some(None),
        family: Some(Some(OrchestratorFamilyIdentifier::IdempotencyStore)),
    });
    assert_eq!(
        err_esc,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(stage_id("saga_runner")),
                family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
                stage_idempotency_key: Some(None),
            })),
            run_idempotency_key: Some(Some(esc_key)),
            disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
            ..Default::default()
        })
    );
    assert_eq!(
        err_esc.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_esc_int)
    );
    assert_eq!(
        out_settled.completion_status,
        SagaCompletionStatus::ConvergedCompleted
    );
} // reconcile_lapsed_handles_missing_record_already_escalated_and_already_settled

/// Covers: XA-03@v2, XA-04@v4, BRANCH-RUN-RECONCILE-LAPSED-COMPENSATION-CONVERGED-OR-ESCALATED, BRANCH-RUN-RECONCILE-LAPSED-FINALIZATION-CONVERGED-OR-FAILED
/// Contract: `ReconcileLapsed` converges `ExecutingForward`/`CompensatingReverse` records to `ConvergedCompensated` (or escalates missing compensations) and converges `Finalizing` records to `ConvergedCompleted` (or fails missing finalizers).
/// Arrange: four lapsed saga records seeded in `ExecutingForward`, `CompensatingReverse`, and `Finalizing` states.
/// Act: invoke `run_saga` in `ReconcileLapsed` mode with wired vs omitted compensation and finalizer invocations.
/// Assert: wired runs return `ConvergedCompensated` and `ConvergedCompleted`, while omitted runs match whole expected `OrchestratorError` and `SagaRunnerInternalError` values.
#[test]
fn reconcile_lapsed_converges_compensation_and_finalization_or_reports_failures() {
    // Arrange
    let (sub, store_deps, custody) = make_store();
    let clock_deps = make_clock_deps(1_700_000_130_000_u64);
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let s1 = stage_id("stage_comp");
    let plan = make_single_comp_plan(&s1);
    let (comp_ok_key, comp_esc_key, fin_ok_key, fin_fail_key) = (
        sample_key(IdempotencyScopeKind::SagaRun, 0xB1),
        sample_key(IdempotencyScopeKind::SagaRun, 0xB2),
        sample_key(IdempotencyScopeKind::SagaRun, 0xB3),
        sample_key(IdempotencyScopeKind::SagaRun, 0xB4),
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        comp_ok_key,
        SagaRunLifecycleState::ExecutingForward,
        SagaEscalationState::Clear,
        SagaStageProgressState::ProvisionallyCommitted,
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        comp_esc_key,
        SagaRunLifecycleState::CompensatingReverse,
        SagaEscalationState::Clear,
        SagaStageProgressState::CompensationInFlight,
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        fin_ok_key,
        SagaRunLifecycleState::Finalizing,
        SagaEscalationState::Clear,
        SagaStageProgressState::FinalizerInFlight,
    );
    seed_lapsed_record(
        &sub,
        &store_deps,
        &custody,
        fin_fail_key,
        SagaRunLifecycleState::Finalizing,
        SagaEscalationState::Clear,
        SagaStageProgressState::ProvisionallyCommitted,
    );

    // Act
    let out_comp = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(comp_ok_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        build_saga_runner_payload(SagaRunnerPayloadOverrides {
            mode: Some(SagaExecutionMode::ReconcileLapsed(Box::new(
                build_reconcile_lapsed_saga_input(ReconcileLapsedSagaInputOverrides {
                    compensation_invocations: Some(BTreeMap::from([(
                        s1.clone(),
                        valid_clock_invocation(0xC1),
                    )])),
                    ..Default::default()
                }),
            ))),
        }),
    ))
    .expect("lapsed compensation must converge");
    let err_comp = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(comp_esc_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        empty_reconcile_payload(),
    ))
    .expect_err("missing compensation during reconcile must escalate");
    let out_fin = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(fin_ok_key),
                saga_custody: Some(Some(custody.clone())),
                ..Default::default()
            },
        ),
        build_saga_runner_payload(SagaRunnerPayloadOverrides {
            mode: Some(SagaExecutionMode::ReconcileLapsed(Box::new(
                build_reconcile_lapsed_saga_input(ReconcileLapsedSagaInputOverrides {
                    finalizer_invocations: Some(BTreeMap::from([(
                        s1.clone(),
                        valid_clock_invocation(0xC2),
                    )])),
                    ..Default::default()
                }),
            ))),
        }),
    ))
    .expect("lapsed finalization must converge");
    let err_fin = poll_ready(run_saga(
        &runner_deps,
        build_saga_runner_params(
            &plan,
            SagaRunnerParamsOverrides {
                run_idempotency_key: Some(fin_fail_key),
                saga_custody: Some(Some(custody)),
                ..Default::default()
            },
        ),
        empty_reconcile_payload(),
    ))
    .expect_err("missing finalizer during reconcile must fail");

    // Assert
    assert_eq!(
        out_comp.completion_status,
        SagaCompletionStatus::ConvergedCompensated
    );
    assert_eq!(out_comp.compensation_outputs.len(), 1);
    let comp_esc_child = sample_key(IdempotencyScopeKind::SagaCompensation, 0xB2);
    let exp_comp_int = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::MissingCompensationInvocation),
        phase: Some(SagaExecutionPhase::LapsedReconciliation),
        stage_id: Some(Some(s1.clone())),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });
    assert_eq!(
        err_comp,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s1.clone()),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(Some(comp_esc_child)),
            })),
            run_idempotency_key: Some(Some(comp_esc_key)),
            disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
            compensation_failures: Some(vec![build_compensation_stage_failure(
                CompensationStageFailureParamsOverrides {
                    stage_id: Some(s1.clone()),
                    family: Some(OrchestratorFamilyIdentifier::Clock),
                    stage_idempotency_key: Some(Some(comp_esc_child)),
                    source: Some(Box::new(exp_comp_int.clone())),
                },
            )]),
            ..Default::default()
        })
    );
    assert_eq!(
        err_comp.recovery_action(),
        OrchestratorRecoveryAction::EscalateToOperatorForReconciliation
    );
    assert_eq!(
        err_comp.downcast_compensation_for_stage_ref::<SagaRunnerInternalError>(&s1),
        Some(&exp_comp_int)
    );
    assert_eq!(
        out_fin.completion_status,
        SagaCompletionStatus::ConvergedCompleted
    );
    assert_eq!(out_fin.finalizer_outputs.len(), 1);
    let fin_fail_child =
        derive_stage_child_key(fin_fail_key, IdempotencyScopeKind::SagaFinalizer, &s1, 0xB2);
    let exp_fin_int = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::MissingFinalizerInvocation),
        phase: Some(SagaExecutionPhase::LapsedReconciliation),
        stage_id: Some(Some(s1.clone())),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });
    assert_eq!(
        err_fin,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s1),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(fin_fail_child),
            })),
            run_idempotency_key: Some(Some(fin_fail_key)),
            disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
            ..Default::default()
        })
    );
    assert_eq!(
        err_fin.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_fin_int)
    );
} // reconcile_lapsed_converges_compensation_and_finalization_or_reports_failures
