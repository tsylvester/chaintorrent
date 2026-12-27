//! Lapsed-saga `Finalizing` convergence helper for [`super::runner_reconcile`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecord, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::port::SagaCheckpointTransition;

use crate::error::{
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, StageFailureContext, StageId,
};

use super::clock_and_custody::{
    BuildOrchestratorErrorInput, build_orchestrator_error, check_drain_deadline,
    checkpoint_saga_run, derive_stage_child_key, read_wall_clock_millis,
};
use super::dispatch::{DispatchedStageFailure, dispatch_stage_invocation};
use super::interface::{
    ReconcileLapsedSagaInput, SagaCompletionStatus, SagaCustodyConfig, SagaExecutionPhase,
    SagaInternalFailureKind, SagaRunOutput, SagaRunnerFuture, SagaRunnerInternalError,
    SagaRunnerParams, StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;
use super::runner_reconcile::build_reconcile_record;

pub(super) struct ReconcileFinalizingContext<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) custody: SagaCustodyConfig,
    pub(super) active_token: FencingToken,
    pub(super) progress_record: SagaRunProgressRecord,
    pub(super) started_at_unix_millis: u64,
    pub(super) compensable_stage_count: u16,
}

pub(super) fn converge_lapsed_finalizing<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    params: SagaRunnerParams<'a>,
    mut input: ReconcileLapsedSagaInput<'a>,
    mut ctx: ReconcileFinalizingContext<'a>,
) -> SagaRunnerFuture<'a> {
    Box::pin(async move {
        let mut entries_by_topo: BTreeMap<u16, SagaStageProgressEntry> = ctx
            .progress_record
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

        let mut finalizer_outputs: StageOutputMap = BTreeMap::new();

        for fin_stage_id in params.folded_plan.compensable_stage_order() {
            let Some(&topo_idx) = stage_to_topo.get(fin_stage_id) else {
                continue;
            };
            let Some(&entry) = entries_by_topo.get(&topo_idx) else {
                continue;
            };
            match entry.progress_state() {
                SagaStageProgressState::Finalized
                | SagaStageProgressState::Compensated
                | SagaStageProgressState::CompensationInFlight
                | SagaStageProgressState::CompensationUnresolvable => continue,
                SagaStageProgressState::ProvisionallyCommitted
                | SagaStageProgressState::FinalizerInFlight => {}
            }

            let Some(folded_stage) = params.folded_plan.stage(fin_stage_id) else {
                continue;
            };
            let expected_family = folded_stage.family();

            match check_drain_deadline(
                deps.clock,
                params.clock_config,
                params.run_idempotency_key,
                params.drain_deadline,
                SagaExecutionPhase::LapsedReconciliation,
                Some(fin_stage_id.clone()),
            ) {
                Ok(true) => {
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fin_stage_id.clone(),
                            family: expected_family,
                            stage_idempotency_key: entry.finalizer_key(),
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                        observed_settlement: None,
                        trigger_source: Box::new(SagaRunnerInternalError {
                            kind: SagaInternalFailureKind::DrainDeadlineElapsed,
                            phase: SagaExecutionPhase::DrainAbandoned,
                            stage_id: Some(fin_stage_id.clone()),
                            family: Some(expected_family),
                        }),
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: Vec::new(),
                    }));
                }
                Ok(false) => {}
                Err(clock_err) => {
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fin_stage_id.clone(),
                            family: OrchestratorFamilyIdentifier::Clock,
                            stage_idempotency_key: entry.finalizer_key(),
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                        observed_settlement: None,
                        trigger_source: clock_err,
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: Vec::new(),
                    }));
                }
            }

            let fin_key = entry.finalizer_key().or_else(|| {
                derive_stage_child_key(
                    params.run_idempotency_key,
                    IdempotencyScopeKind::SagaFinalizer,
                    fin_stage_id,
                    0xB2_u8,
                )
            });
            let result = match input.finalizer_invocations.remove(fin_stage_id) {
                Some(inv) if inv.family() == expected_family => {
                    dispatch_stage_invocation(
                        deps,
                        SagaExecutionPhase::LapsedReconciliation,
                        fin_stage_id,
                        inv,
                    )
                    .await
                }
                Some(_) | None => Err(DispatchedStageFailure {
                    disposition: OrchestratorFailureDisposition::SettledPostEffectFailure,
                    observed_settlement: None,
                    source: Box::new(SagaRunnerInternalError {
                        kind: SagaInternalFailureKind::MissingFinalizerInvocation,
                        phase: SagaExecutionPhase::LapsedReconciliation,
                        stage_id: Some(fin_stage_id.clone()),
                        family: Some(expected_family),
                    }),
                    recovered_wrappers: Vec::new(),
                }),
            };

            match result {
                Ok(output) => {
                    finalizer_outputs.insert(fin_stage_id.clone(), output);
                    if let Ok(updated) =
                        SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                            topological_index: entry.topological_index(),
                            stage_key: entry.stage_key(),
                            compensation_key: entry.compensation_key(),
                            finalizer_key: fin_key,
                            progress_state: SagaStageProgressState::Finalized,
                        })
                    {
                        entries_by_topo.insert(topo_idx, updated);
                    }
                }
                Err(fin_fail) => {
                    let (disposition, observed_settlement) =
                        match (fin_fail.disposition, fin_fail.observed_settlement) {
                            (OrchestratorFailureDisposition::ReplayedFailure, Some(outcome)) => (
                                OrchestratorFailureDisposition::ReplayedFailure,
                                Some(outcome),
                            ),
                            (
                                OrchestratorFailureDisposition::ValueRefusal
                                | OrchestratorFailureDisposition::PreEffectFailure
                                | OrchestratorFailureDisposition::SettledPostEffectFailure
                                | OrchestratorFailureDisposition::AmbiguousInFlightFailure
                                | OrchestratorFailureDisposition::ReplayedFailure,
                                None,
                            )
                            | (
                                OrchestratorFailureDisposition::ValueRefusal
                                | OrchestratorFailureDisposition::PreEffectFailure
                                | OrchestratorFailureDisposition::SettledPostEffectFailure
                                | OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                                Some(_),
                            ) => (
                                OrchestratorFailureDisposition::SettledPostEffectFailure,
                                None,
                            ),
                        };
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fin_stage_id.clone(),
                            family: expected_family,
                            stage_idempotency_key: fin_key,
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition,
                        observed_settlement,
                        trigger_source: fin_fail.source,
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: Vec::new(),
                    }));
                }
            }
        }

        let completed_at_unix_millis = read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.run_idempotency_key,
            SagaExecutionPhase::LapsedReconciliation,
            None,
        )
        .unwrap_or(ctx.started_at_unix_millis);

        if let Some(rec) = build_reconcile_record(
            &ctx.custody,
            &params,
            ctx.active_token,
            completed_at_unix_millis,
            SagaRunLifecycleState::Completed,
            SagaEscalationState::Clear,
            &entries_by_topo,
        ) && let Ok(resp) = checkpoint_saga_run(
            ctx.store_deps,
            &ctx.custody,
            params.run_idempotency_key,
            completed_at_unix_millis,
            ctx.compensable_stage_count,
            SagaCheckpointTransition::FencedUpdate(Box::new(rec)),
        )
        .await
        {
            ctx.active_token = resp.active_fencing_token;
            ctx.progress_record = resp.progress_record;
        }

        Ok(SagaRunOutput {
            plan_name: params.folded_plan.plan_name().clone(),
            run_idempotency_key: params.run_idempotency_key,
            completion_status: SagaCompletionStatus::ConvergedCompleted,
            active_fencing_token: Some(ctx.active_token),
            final_progress: Some(ctx.progress_record),
            stage_outputs: BTreeMap::new(),
            compensation_outputs: BTreeMap::new(),
            finalizer_outputs,
            custody_commit_receipts: Vec::new(),
            erasure_receipts: Vec::new(),
            started_at_unix_millis: ctx.started_at_unix_millis,
            completed_at_unix_millis,
        })
    })
}
