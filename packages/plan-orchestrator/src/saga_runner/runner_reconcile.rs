//! `ReconcileLapsed` lapsed-saga reclamation and convergence engine for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use idempotency_store_port::declaration::{
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::SagaCheckpointTransition;

use crate::error::{
    CompensationStageFailure, CompensationStageFailureParams, MAX_COMPENSATION_FAILURE_COUNT,
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, StageFailureContext, StageId,
};

use super::clock_and_custody::{
    BuildOrchestratorErrorInput, build_orchestrator_error, check_drain_deadline,
    checkpoint_saga_run, derive_stage_child_key, fallback_stage_id, read_wall_clock_millis,
};
use super::dispatch::{DispatchedStageFailure, dispatch_stage_invocation};
use super::interface::{
    ReconcileLapsedSagaInput, SagaCompletionStatus, SagaCustodyConfig, SagaExecutionPhase,
    SagaInternalFailureKind, SagaRunOutput, SagaRunnerFuture, SagaRunnerInternalError,
    SagaRunnerParams, StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;
use super::runner_reconcile_final::{ReconcileFinalizingContext, converge_lapsed_finalizing};

pub(super) fn build_reconcile_record(
    custody: &SagaCustodyConfig,
    params: &SagaRunnerParams<'_>,
    fencing_token: boundary_wrappers::idempotency_primitives::FencingToken,
    updated_at_unix_millis: u64,
    lifecycle_state: SagaRunLifecycleState,
    escalation_state: SagaEscalationState,
    entries_by_topo: &BTreeMap<u16, SagaStageProgressEntry>,
) -> Option<SagaRunProgressRecord> {
    let clamped_time =
        updated_at_unix_millis.max(params.run_idempotency_key.issued_at_unix_millis());
    SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
        record_version: custody.record_version,
        namespace: custody.store_plan_params.namespace().clone(),
        run_key: params.run_idempotency_key,
        fencing_token,
        updated_at_unix_millis: clamped_time,
        lifecycle_state,
        escalation_state,
        compensable_stages: entries_by_topo.values().copied().collect(),
    })
    .ok()
}

pub(super) fn execute_reconcile_lapsed<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    params: SagaRunnerParams<'a>,
    mut input: ReconcileLapsedSagaInput<'a>,
) -> SagaRunnerFuture<'a> {
    Box::pin(async move {
        if params.run_idempotency_key.scope_kind() != IdempotencyScopeKind::SagaRun {
            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                trigger_stage: StageFailureContext {
                    stage_id: fallback_stage_id(),
                    family: OrchestratorFamilyIdentifier::IdempotencyStore,
                    stage_idempotency_key: None,
                },
                run_idempotency_key: None,
                disposition: OrchestratorFailureDisposition::PreEffectFailure,
                observed_settlement: None,
                trigger_source: Box::new(SagaRunnerInternalError {
                    kind: SagaInternalFailureKind::InvalidRunKeyScope,
                    phase: SagaExecutionPhase::Preflight,
                    stage_id: None,
                    family: None,
                }),
                compensation_failures: Vec::new(),
                recovered_single_use_inputs: Vec::new(),
            }));
        }

        let (Some(store_deps), Some(custody)) =
            (deps.idempotency_store, params.saga_custody.as_ref())
        else {
            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                trigger_stage: StageFailureContext {
                    stage_id: fallback_stage_id(),
                    family: OrchestratorFamilyIdentifier::IdempotencyStore,
                    stage_idempotency_key: None,
                },
                run_idempotency_key: Some(params.run_idempotency_key),
                disposition: OrchestratorFailureDisposition::PreEffectFailure,
                observed_settlement: None,
                trigger_source: Box::new(SagaRunnerInternalError {
                    kind: SagaInternalFailureKind::MissingSagaCustodyConfig,
                    phase: SagaExecutionPhase::Preflight,
                    stage_id: None,
                    family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
                }),
                compensation_failures: Vec::new(),
                recovered_single_use_inputs: Vec::new(),
            }));
        };

        let started_at_unix_millis = match read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.run_idempotency_key,
            SagaExecutionPhase::LapsedReconciliation,
            None,
        ) {
            Ok(ts) => ts,
            Err(clock_err) => {
                return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                    trigger_stage: StageFailureContext {
                        stage_id: fallback_stage_id(),
                        family: OrchestratorFamilyIdentifier::Clock,
                        stage_idempotency_key: None,
                    },
                    run_idempotency_key: Some(params.run_idempotency_key),
                    disposition: OrchestratorFailureDisposition::PreEffectFailure,
                    observed_settlement: None,
                    trigger_source: clock_err,
                    compensation_failures: Vec::new(),
                    recovered_single_use_inputs: Vec::new(),
                }));
            }
        };

        let compensable_stage_count =
            u16::try_from(params.folded_plan.compensable_stage_order().len()).unwrap_or(u16::MAX);

        let reclaimed = match checkpoint_saga_run(
            store_deps,
            custody,
            params.run_idempotency_key,
            started_at_unix_millis,
            compensable_stage_count,
            SagaCheckpointTransition::ReclaimLapsed {
                run_key: params.run_idempotency_key,
            },
        )
        .await
        {
            Ok(resp) => resp,
            Err(store_fail) => {
                if let Some(store_err) = store_fail.error.downcast_ref::<IdempotencyStoreError>()
                    && let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)) =
                        store_err.refusal_detail()
                {
                    let completed_at_unix_millis = read_wall_clock_millis(
                        deps.clock,
                        params.clock_config,
                        params.run_idempotency_key,
                        SagaExecutionPhase::LapsedReconciliation,
                        None,
                    )
                    .unwrap_or(started_at_unix_millis);
                    return Ok(SagaRunOutput {
                        plan_name: params.folded_plan.plan_name().clone(),
                        run_idempotency_key: params.run_idempotency_key,
                        completion_status: SagaCompletionStatus::ConvergedCompleted,
                        active_fencing_token: Some(ctx.settled_fencing_token()),
                        final_progress: None,
                        stage_outputs: BTreeMap::new(),
                        compensation_outputs: BTreeMap::new(),
                        finalizer_outputs: BTreeMap::new(),
                        custody_commit_receipts: Vec::new(),
                        erasure_receipts: Vec::new(),
                        started_at_unix_millis,
                        completed_at_unix_millis,
                    });
                }
                return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                    trigger_stage: StageFailureContext {
                        stage_id: fallback_stage_id(),
                        family: OrchestratorFamilyIdentifier::IdempotencyStore,
                        stage_idempotency_key: None,
                    },
                    run_idempotency_key: Some(params.run_idempotency_key),
                    disposition: store_fail.disposition,
                    observed_settlement: store_fail.observed_settlement,
                    trigger_source: store_fail.error,
                    compensation_failures: Vec::new(),
                    recovered_single_use_inputs: Vec::new(),
                }));
            }
        };

        let mut active_token = reclaimed.active_fencing_token;
        let mut progress_record = reclaimed.progress_record;

        match progress_record.lifecycle_state() {
            SagaRunLifecycleState::EscalatedUnresolvable => {
                Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                    trigger_stage: StageFailureContext {
                        stage_id: fallback_stage_id(),
                        family: OrchestratorFamilyIdentifier::IdempotencyStore,
                        stage_idempotency_key: None,
                    },
                    run_idempotency_key: Some(params.run_idempotency_key),
                    disposition: OrchestratorFailureDisposition::SettledPostEffectFailure,
                    observed_settlement: None,
                    trigger_source: Box::new(SagaRunnerInternalError {
                        kind: SagaInternalFailureKind::AlreadyEscalatedUnresolvable,
                        phase: SagaExecutionPhase::LapsedReconciliation,
                        stage_id: None,
                        family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
                    }),
                    compensation_failures: Vec::new(),
                    recovered_single_use_inputs: Vec::new(),
                }))
            }
            SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted => {
                let status = match progress_record.lifecycle_state() {
                    SagaRunLifecycleState::Completed => SagaCompletionStatus::ConvergedCompleted,
                    SagaRunLifecycleState::CompensatedAborted => {
                        SagaCompletionStatus::ConvergedCompensated
                    }
                    SagaRunLifecycleState::ExecutingForward
                    | SagaRunLifecycleState::CompensatingReverse
                    | SagaRunLifecycleState::Finalizing
                    | SagaRunLifecycleState::EscalatedUnresolvable => {
                        unreachable!("already matched Completed or CompensatedAborted")
                    }
                };
                let completed_at_unix_millis = read_wall_clock_millis(
                    deps.clock,
                    params.clock_config,
                    params.run_idempotency_key,
                    SagaExecutionPhase::LapsedReconciliation,
                    None,
                )
                .unwrap_or(started_at_unix_millis);
                Ok(SagaRunOutput {
                    plan_name: params.folded_plan.plan_name().clone(),
                    run_idempotency_key: params.run_idempotency_key,
                    completion_status: status,
                    active_fencing_token: Some(active_token),
                    final_progress: Some(progress_record),
                    stage_outputs: BTreeMap::new(),
                    compensation_outputs: BTreeMap::new(),
                    finalizer_outputs: BTreeMap::new(),
                    custody_commit_receipts: Vec::new(),
                    erasure_receipts: Vec::new(),
                    started_at_unix_millis,
                    completed_at_unix_millis,
                })
            }
            SagaRunLifecycleState::ExecutingForward
            | SagaRunLifecycleState::CompensatingReverse => {
                let mut entries_by_topo: BTreeMap<u16, SagaStageProgressEntry> = progress_record
                    .compensable_stages()
                    .iter()
                    .copied()
                    .map(|entry| (entry.topological_index(), entry))
                    .collect();
                let mut stage_to_topo: BTreeMap<StageId, u16> = BTreeMap::new();
                for (idx, stage_id) in params
                    .folded_plan
                    .topological_stage_order()
                    .iter()
                    .enumerate()
                {
                    if let Ok(topo_u16) = u16::try_from(idx) {
                        stage_to_topo.insert(stage_id.clone(), topo_u16);
                    }
                }

                if let Some(rec) = build_reconcile_record(
                    custody,
                    &params,
                    active_token,
                    started_at_unix_millis,
                    SagaRunLifecycleState::CompensatingReverse,
                    SagaEscalationState::Clear,
                    &entries_by_topo,
                ) && let Ok(resp) = checkpoint_saga_run(
                    store_deps,
                    custody,
                    params.run_idempotency_key,
                    started_at_unix_millis,
                    compensable_stage_count,
                    SagaCheckpointTransition::FencedUpdate(Box::new(rec)),
                )
                .await
                {
                    active_token = resp.active_fencing_token;
                    progress_record = resp.progress_record;
                }

                let mut compensation_outputs: StageOutputMap = BTreeMap::new();
                let mut comp_failures: Vec<CompensationStageFailure> = Vec::new();

                for comp_stage_id in params.folded_plan.reverse_compensable_stage_order() {
                    let Some(&topo_idx) = stage_to_topo.get(comp_stage_id) else {
                        continue;
                    };
                    let Some(&entry) = entries_by_topo.get(&topo_idx) else {
                        continue;
                    };
                    match entry.progress_state() {
                        SagaStageProgressState::Compensated
                        | SagaStageProgressState::Finalized
                        | SagaStageProgressState::FinalizerInFlight => continue,
                        SagaStageProgressState::ProvisionallyCommitted
                        | SagaStageProgressState::CompensationInFlight
                        | SagaStageProgressState::CompensationUnresolvable => {}
                    }

                    let Some(folded_stage) = params.folded_plan.stage(comp_stage_id) else {
                        continue;
                    };
                    let expected_family = folded_stage.family();

                    match check_drain_deadline(
                        deps.clock,
                        params.clock_config,
                        params.run_idempotency_key,
                        params.drain_deadline,
                        SagaExecutionPhase::LapsedReconciliation,
                        Some(comp_stage_id.clone()),
                    ) {
                        Ok(true) => {
                            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                                trigger_stage: StageFailureContext {
                                    stage_id: comp_stage_id.clone(),
                                    family: expected_family,
                                    stage_idempotency_key: entry.compensation_key(),
                                },
                                run_idempotency_key: Some(params.run_idempotency_key),
                                disposition:
                                    OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                                observed_settlement: None,
                                trigger_source: Box::new(SagaRunnerInternalError {
                                    kind: SagaInternalFailureKind::DrainDeadlineElapsed,
                                    phase: SagaExecutionPhase::DrainAbandoned,
                                    stage_id: Some(comp_stage_id.clone()),
                                    family: Some(expected_family),
                                }),
                                compensation_failures: comp_failures,
                                recovered_single_use_inputs: Vec::new(),
                            }));
                        }
                        Ok(false) => {}
                        Err(clock_err) => {
                            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                                trigger_stage: StageFailureContext {
                                    stage_id: comp_stage_id.clone(),
                                    family: OrchestratorFamilyIdentifier::Clock,
                                    stage_idempotency_key: entry.compensation_key(),
                                },
                                run_idempotency_key: Some(params.run_idempotency_key),
                                disposition:
                                    OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                                observed_settlement: None,
                                trigger_source: clock_err,
                                compensation_failures: comp_failures,
                                recovered_single_use_inputs: Vec::new(),
                            }));
                        }
                    }

                    let comp_key = entry.compensation_key().or_else(|| {
                        derive_stage_child_key(
                            params.run_idempotency_key,
                            IdempotencyScopeKind::SagaCompensation,
                            comp_stage_id,
                            0xB1_u8,
                        )
                    });
                    let result = match input.compensation_invocations.remove(comp_stage_id) {
                        Some(inv) if inv.family() == expected_family => {
                            dispatch_stage_invocation(
                                deps,
                                SagaExecutionPhase::LapsedReconciliation,
                                comp_stage_id,
                                inv,
                            )
                            .await
                        }
                        Some(_) | None => Err(DispatchedStageFailure {
                            disposition: OrchestratorFailureDisposition::PreEffectFailure,
                            observed_settlement: None,
                            source: Box::new(SagaRunnerInternalError {
                                kind: SagaInternalFailureKind::MissingCompensationInvocation,
                                phase: SagaExecutionPhase::LapsedReconciliation,
                                stage_id: Some(comp_stage_id.clone()),
                                family: Some(expected_family),
                            }),
                            recovered_wrappers: Vec::new(),
                        }),
                    };

                    match result {
                        Ok(output) => {
                            compensation_outputs.insert(comp_stage_id.clone(), output);
                            if let Ok(updated) = SagaStageProgressEntry::try_new(
                                SagaStageProgressEntryConstructorParams {
                                    topological_index: entry.topological_index(),
                                    stage_key: entry.stage_key(),
                                    compensation_key: comp_key,
                                    finalizer_key: entry.finalizer_key(),
                                    progress_state: SagaStageProgressState::Compensated,
                                },
                            ) {
                                entries_by_topo.insert(topo_idx, updated);
                            }
                        }
                        Err(comp_err) => {
                            if comp_failures.len() < MAX_COMPENSATION_FAILURE_COUNT
                                && let Ok(failure) = CompensationStageFailure::try_new(
                                    CompensationStageFailureParams {
                                        stage_id: comp_stage_id.clone(),
                                        family: expected_family,
                                        stage_idempotency_key: comp_key,
                                        source: comp_err.source,
                                    },
                                )
                            {
                                comp_failures.push(failure);
                            }
                            if let Ok(updated) = SagaStageProgressEntry::try_new(
                                SagaStageProgressEntryConstructorParams {
                                    topological_index: entry.topological_index(),
                                    stage_key: entry.stage_key(),
                                    compensation_key: comp_key,
                                    finalizer_key: entry.finalizer_key(),
                                    progress_state:
                                        SagaStageProgressState::CompensationUnresolvable,
                                },
                            ) {
                                entries_by_topo.insert(topo_idx, updated);
                            }
                            if let Some(rec) = build_reconcile_record(
                                custody,
                                &params,
                                active_token,
                                started_at_unix_millis,
                                SagaRunLifecycleState::EscalatedUnresolvable,
                                SagaEscalationState::PendingOperatorAlert,
                                &entries_by_topo,
                            ) && let Ok(resp) = checkpoint_saga_run(
                                store_deps,
                                custody,
                                params.run_idempotency_key,
                                started_at_unix_millis,
                                compensable_stage_count,
                                SagaCheckpointTransition::FencedUpdate(Box::new(rec)),
                            )
                            .await
                            {
                                active_token = resp.active_fencing_token;
                                progress_record = resp.progress_record;
                            }
                        }
                    }
                }

                if !comp_failures.is_empty() {
                    let first_stage = comp_failures
                        .first()
                        .map(|f| (f.stage_id().clone(), f.family(), f.stage_idempotency_key()))
                        .unwrap_or_else(|| {
                            (
                                fallback_stage_id(),
                                OrchestratorFamilyIdentifier::IdempotencyStore,
                                None,
                            )
                        });
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: first_stage.0.clone(),
                            family: first_stage.1,
                            stage_idempotency_key: first_stage.2.copied(),
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition: OrchestratorFailureDisposition::SettledPostEffectFailure,
                        observed_settlement: None,
                        trigger_source: Box::new(SagaRunnerInternalError {
                            kind: SagaInternalFailureKind::AlreadyEscalatedUnresolvable,
                            phase: SagaExecutionPhase::LapsedReconciliation,
                            stage_id: Some(first_stage.0),
                            family: Some(first_stage.1),
                        }),
                        compensation_failures: comp_failures,
                        recovered_single_use_inputs: Vec::new(),
                    }));
                }

                let completed_at_unix_millis = read_wall_clock_millis(
                    deps.clock,
                    params.clock_config,
                    params.run_idempotency_key,
                    SagaExecutionPhase::LapsedReconciliation,
                    None,
                )
                .unwrap_or(started_at_unix_millis);

                if let Some(rec) = build_reconcile_record(
                    custody,
                    &params,
                    active_token,
                    completed_at_unix_millis,
                    SagaRunLifecycleState::CompensatedAborted,
                    SagaEscalationState::Clear,
                    &entries_by_topo,
                ) && let Ok(resp) = checkpoint_saga_run(
                    store_deps,
                    custody,
                    params.run_idempotency_key,
                    completed_at_unix_millis,
                    compensable_stage_count,
                    SagaCheckpointTransition::FencedUpdate(Box::new(rec)),
                )
                .await
                {
                    active_token = resp.active_fencing_token;
                    progress_record = resp.progress_record;
                }

                Ok(SagaRunOutput {
                    plan_name: params.folded_plan.plan_name().clone(),
                    run_idempotency_key: params.run_idempotency_key,
                    completion_status: SagaCompletionStatus::ConvergedCompensated,
                    active_fencing_token: Some(active_token),
                    final_progress: Some(progress_record),
                    stage_outputs: BTreeMap::new(),
                    compensation_outputs,
                    finalizer_outputs: BTreeMap::new(),
                    custody_commit_receipts: Vec::new(),
                    erasure_receipts: Vec::new(),
                    started_at_unix_millis,
                    completed_at_unix_millis,
                })
            }
            SagaRunLifecycleState::Finalizing => {
                let owned_custody = custody.clone();
                converge_lapsed_finalizing(
                    deps,
                    params,
                    input,
                    ReconcileFinalizingContext {
                        store_deps,
                        custody: owned_custody,
                        active_token,
                        progress_record,
                        started_at_unix_millis,
                        compensable_stage_count,
                    },
                )
                .await
            }
        }
    })
}
