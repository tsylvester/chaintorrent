//! `FreshRun` flat topological saga execution engine for [`super`].

use std::collections::BTreeMap;

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use idempotency_store_port::declaration::{
    SagaEscalationState, SagaRunLifecycleState, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::port::SagaCheckpointTransition;

use crate::error::{
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, StageFailureContext,
    StageFinalityMode,
};

use super::clock_and_custody::{
    BuildOrchestratorErrorInput, build_orchestrator_error, check_drain_deadline,
    checkpoint_saga_run, derive_stage_child_key, drain_queued_inputs_for_failure,
    erase_sealed_in_flight_inputs, fallback_stage_id, read_wall_clock_millis,
};
use super::dispatch::{DispatchedStageFailure, dispatch_stage_invocation};
use super::interface::{
    FreshSagaRunInput, SagaCompletionStatus, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunOutput, SagaRunnerFuture, SagaRunnerInternalError, SagaRunnerParams, StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;
use super::runner_fresh_final::{run_fresh_finalization, seal_queued_in_flight_inputs};
use super::runner_fresh_helpers::{
    SagaProgressTracker, run_reverse_compensation, validate_fresh_preflight,
};

pub(super) fn execute_fresh_saga<'a>(
    deps: &'a SagaRunnerDeps<'a>,
    params: SagaRunnerParams<'a>,
    mut input: FreshSagaRunInput<'a>,
) -> SagaRunnerFuture<'a> {
    Box::pin(async move {
        validate_fresh_preflight(deps, &params, &mut input)?;

        let started_at_unix_millis = match read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.run_idempotency_key,
            SagaExecutionPhase::Preflight,
            None,
        ) {
            Ok(ts) => ts,
            Err(clock_err) => {
                let recovered = drain_queued_inputs_for_failure(
                    &mut input.queued_single_use_inputs,
                    OrchestratorFailureDisposition::PreEffectFailure,
                    None,
                    Vec::new(),
                );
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
                    recovered_single_use_inputs: recovered,
                }));
            }
        };

        let mut tracker = SagaProgressTracker::new(&params);
        if params.folded_plan.has_compensable_stages()
            && let (Some(store_deps), Some(custody)) =
                (deps.idempotency_store, params.saga_custody.as_ref())
        {
            let initial_record = match tracker.build_record(
                custody,
                params.run_idempotency_key,
                FencingToken::initial(),
                started_at_unix_millis,
                SagaRunLifecycleState::ExecutingForward,
                SagaEscalationState::Clear,
            ) {
                Ok(rec) => rec,
                Err(err) => {
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        OrchestratorFailureDisposition::PreEffectFailure,
                        None,
                        Vec::new(),
                    );
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fallback_stage_id(),
                            family: OrchestratorFamilyIdentifier::IdempotencyStore,
                            stage_idempotency_key: None,
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition: OrchestratorFailureDisposition::PreEffectFailure,
                        observed_settlement: None,
                        trigger_source: err,
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: recovered,
                    }));
                }
            };

            match checkpoint_saga_run(
                store_deps,
                custody,
                params.run_idempotency_key,
                started_at_unix_millis,
                tracker.compensable_stage_count,
                SagaCheckpointTransition::InitialGrant(Box::new(initial_record)),
            )
            .await
            {
                Ok(resp) => {
                    tracker.active_fencing_token = Some(resp.active_fencing_token);
                    tracker.current_progress = Some(resp.progress_record);
                }
                Err(store_fail) => {
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        store_fail.disposition,
                        None,
                        store_fail.recovered_wrappers,
                    );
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
                        recovered_single_use_inputs: recovered,
                    }));
                }
            }
        }

        let (sealed_records, custody_commit_receipts) = seal_queued_in_flight_inputs(
            deps,
            &params,
            &mut input,
            &tracker,
            started_at_unix_millis,
        )
        .await?;

        let mut stage_outputs: StageOutputMap = BTreeMap::new();
        let mut compensation_outputs: StageOutputMap = BTreeMap::new();
        let mut finalizer_outputs: StageOutputMap = BTreeMap::new();

        for stage_id in params.folded_plan.topological_stage_order() {
            let Some(folded_stage) = params.folded_plan.stage(stage_id) else {
                continue;
            };
            let expected_family = folded_stage.family();

            match check_drain_deadline(
                deps.clock,
                params.clock_config,
                params.run_idempotency_key,
                params.drain_deadline,
                SagaExecutionPhase::Forward,
                Some(stage_id.clone()),
            ) {
                Ok(true) => {
                    let disposition = if tracker.provisionally_committed.is_empty() {
                        OrchestratorFailureDisposition::PreEffectFailure
                    } else {
                        OrchestratorFailureDisposition::AmbiguousInFlightFailure
                    };
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        disposition,
                        Some(stage_id),
                        Vec::new(),
                    );
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: stage_id.clone(),
                            family: expected_family,
                            stage_idempotency_key: None,
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition,
                        observed_settlement: None,
                        trigger_source: Box::new(SagaRunnerInternalError {
                            kind: SagaInternalFailureKind::DrainDeadlineElapsed,
                            phase: SagaExecutionPhase::DrainAbandoned,
                            stage_id: Some(stage_id.clone()),
                            family: Some(expected_family),
                        }),
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: recovered,
                    }));
                }
                Ok(false) => {}
                Err(clock_err) => {
                    let disposition = if tracker.provisionally_committed.is_empty() {
                        OrchestratorFailureDisposition::PreEffectFailure
                    } else {
                        OrchestratorFailureDisposition::AmbiguousInFlightFailure
                    };
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        disposition,
                        Some(stage_id),
                        Vec::new(),
                    );
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: stage_id.clone(),
                            family: OrchestratorFamilyIdentifier::Clock,
                            stage_idempotency_key: None,
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition,
                        observed_settlement: None,
                        trigger_source: clock_err,
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: recovered,
                    }));
                }
            }

            let (stage_key_opt, dispatch_result) = match input.forward_invocations.remove(stage_id)
            {
                Some(inv) if inv.family() == expected_family => {
                    let key = inv.stage_idempotency_key();
                    let res =
                        dispatch_stage_invocation(deps, SagaExecutionPhase::Forward, stage_id, inv)
                            .await;
                    (key, res)
                }
                Some(_) | None => (
                    None,
                    Err(DispatchedStageFailure {
                        disposition: OrchestratorFailureDisposition::PreEffectFailure,
                        observed_settlement: None,
                        source: Box::new(SagaRunnerInternalError {
                            kind: SagaInternalFailureKind::MissingStageInvocation,
                            phase: SagaExecutionPhase::Forward,
                            stage_id: Some(stage_id.clone()),
                            family: Some(expected_family),
                        }),
                        recovered_wrappers: Vec::new(),
                    }),
                ),
            };

            match dispatch_result {
                Ok(output) => {
                    let _ = input.queued_single_use_inputs.remove(stage_id);
                    stage_outputs.insert(stage_id.clone(), output);
                    if folded_stage.effect_profile().finality_mode()
                        == Some(StageFinalityMode::Compensable)
                    {
                        tracker.provisionally_committed.insert(stage_id.clone());
                        let topo_index = tracker
                            .stage_topo_indices
                            .get(stage_id)
                            .copied()
                            .unwrap_or(0);
                        let entry_stage_key = stage_key_opt
                            .filter(|key| key.scope_kind() == IdempotencyScopeKind::StageExecution)
                            .or_else(|| {
                                derive_stage_child_key(
                                    params.run_idempotency_key,
                                    IdempotencyScopeKind::StageExecution,
                                    stage_id,
                                    0xA2_u8,
                                )
                            });
                        if let Some(entry_key) = entry_stage_key
                            && let Ok(entry) = SagaStageProgressEntry::try_new(
                                SagaStageProgressEntryConstructorParams {
                                    topological_index: topo_index,
                                    stage_key: entry_key,
                                    compensation_key: derive_stage_child_key(
                                        params.run_idempotency_key,
                                        IdempotencyScopeKind::SagaCompensation,
                                        stage_id,
                                        0xB1_u8,
                                    ),
                                    finalizer_key: derive_stage_child_key(
                                        params.run_idempotency_key,
                                        IdempotencyScopeKind::SagaFinalizer,
                                        stage_id,
                                        0xB2_u8,
                                    ),
                                    progress_state: SagaStageProgressState::ProvisionallyCommitted,
                                },
                            )
                        {
                            tracker.entries_by_stage.insert(stage_id.clone(), entry);
                        }
                        if let (Some(store_deps), Some(custody), Some(tok)) = (
                            deps.idempotency_store,
                            params.saga_custody.as_ref(),
                            tracker.active_fencing_token,
                        ) {
                            let cp_ts = read_wall_clock_millis(
                                deps.clock,
                                params.clock_config,
                                params.run_idempotency_key,
                                SagaExecutionPhase::Forward,
                                Some(stage_id.clone()),
                            )
                            .unwrap_or(started_at_unix_millis);
                            if let Ok(record) = tracker.build_record(
                                custody,
                                params.run_idempotency_key,
                                tok,
                                cp_ts,
                                SagaRunLifecycleState::ExecutingForward,
                                SagaEscalationState::Clear,
                            ) {
                                match checkpoint_saga_run(
                                    store_deps,
                                    custody,
                                    params.run_idempotency_key,
                                    cp_ts,
                                    tracker.compensable_stage_count,
                                    SagaCheckpointTransition::FencedUpdate(Box::new(record)),
                                )
                                .await
                                {
                                    Ok(resp) => {
                                        tracker.active_fencing_token =
                                            Some(resp.active_fencing_token);
                                        tracker.current_progress = Some(resp.progress_record);
                                    }
                                    Err(store_fail) => {
                                        let recovered = drain_queued_inputs_for_failure(
                                            &mut input.queued_single_use_inputs,
                                            store_fail.disposition,
                                            None,
                                            store_fail.recovered_wrappers,
                                        );
                                        return Err(build_orchestrator_error(
                                        BuildOrchestratorErrorInput {
                                            trigger_stage: StageFailureContext {
                                                stage_id: stage_id.clone(),
                                                family:
                                                    OrchestratorFamilyIdentifier::IdempotencyStore,
                                                stage_idempotency_key: stage_key_opt,
                                            },
                                            run_idempotency_key: Some(params.run_idempotency_key),
                                            disposition: store_fail.disposition,
                                            observed_settlement: store_fail.observed_settlement,
                                            trigger_source: store_fail.error,
                                            compensation_failures: Vec::new(),
                                            recovered_single_use_inputs: recovered,
                                        },
                                    ));
                                    }
                                }
                            }
                        }
                    }
                }
                Err(stage_fail) => {
                    let comp_ts = read_wall_clock_millis(
                        deps.clock,
                        params.clock_config,
                        params.run_idempotency_key,
                        SagaExecutionPhase::Compensation,
                        Some(stage_id.clone()),
                    )
                    .unwrap_or(started_at_unix_millis);

                    if tracker.provisionally_committed.is_empty() {
                        if let (Some(store_deps), Some(custody), Some(tok)) = (
                            deps.idempotency_store,
                            params.saga_custody.as_ref(),
                            tracker.active_fencing_token,
                        ) && let Ok(record) = tracker.build_record(
                            custody,
                            params.run_idempotency_key,
                            tok,
                            comp_ts,
                            SagaRunLifecycleState::CompensatedAborted,
                            SagaEscalationState::Clear,
                        ) {
                            let _ = checkpoint_saga_run(
                                store_deps,
                                custody,
                                params.run_idempotency_key,
                                comp_ts,
                                tracker.compensable_stage_count,
                                SagaCheckpointTransition::FencedUpdate(Box::new(record)),
                            )
                            .await;
                        }
                        if let (Some(cipher_deps), Some(at_rest_cfg)) =
                            (deps.at_rest_cipher, params.at_rest_custody.as_ref())
                        {
                            let _ = erase_sealed_in_flight_inputs(
                                cipher_deps,
                                at_rest_cfg,
                                sealed_records,
                                AtRestErasureReason::CompensationPurged,
                                comp_ts,
                            )
                            .await;
                        }
                        let recovered = drain_queued_inputs_for_failure(
                            &mut input.queued_single_use_inputs,
                            stage_fail.disposition,
                            Some(stage_id),
                            stage_fail.recovered_wrappers,
                        );
                        return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                            trigger_stage: StageFailureContext {
                                stage_id: stage_id.clone(),
                                family: expected_family,
                                stage_idempotency_key: stage_key_opt,
                            },
                            run_idempotency_key: Some(params.run_idempotency_key),
                            disposition: stage_fail.disposition,
                            observed_settlement: stage_fail.observed_settlement,
                            trigger_source: stage_fail.source,
                            compensation_failures: Vec::new(),
                            recovered_single_use_inputs: recovered,
                        }));
                    }

                    match run_reverse_compensation(
                        deps,
                        &params,
                        &mut tracker,
                        &mut input.compensation_invocations,
                        &mut compensation_outputs,
                        comp_ts,
                    )
                    .await
                    {
                        Ok(comp_failures) => {
                            if comp_failures.is_empty()
                                && let (Some(cipher_deps), Some(at_rest_cfg)) =
                                    (deps.at_rest_cipher, params.at_rest_custody.as_ref())
                            {
                                let _ = erase_sealed_in_flight_inputs(
                                    cipher_deps,
                                    at_rest_cfg,
                                    sealed_records,
                                    AtRestErasureReason::CompensationPurged,
                                    comp_ts,
                                )
                                .await;
                            }
                            let recovered = drain_queued_inputs_for_failure(
                                &mut input.queued_single_use_inputs,
                                stage_fail.disposition,
                                Some(stage_id),
                                stage_fail.recovered_wrappers,
                            );
                            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                                trigger_stage: StageFailureContext {
                                    stage_id: stage_id.clone(),
                                    family: expected_family,
                                    stage_idempotency_key: stage_key_opt,
                                },
                                run_idempotency_key: Some(params.run_idempotency_key),
                                disposition: stage_fail.disposition,
                                observed_settlement: stage_fail.observed_settlement,
                                trigger_source: stage_fail.source,
                                compensation_failures: comp_failures,
                                recovered_single_use_inputs: recovered,
                            }));
                        }
                        Err((drain_or_clock_err, partial_comp_failures)) => {
                            let recovered = drain_queued_inputs_for_failure(
                                &mut input.queued_single_use_inputs,
                                OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                                Some(stage_id),
                                Vec::new(),
                            );
                            return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                                trigger_stage: StageFailureContext {
                                    stage_id: stage_id.clone(),
                                    family: expected_family,
                                    stage_idempotency_key: stage_key_opt,
                                },
                                run_idempotency_key: Some(params.run_idempotency_key),
                                disposition:
                                    OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                                observed_settlement: None,
                                trigger_source: drain_or_clock_err,
                                compensation_failures: partial_comp_failures,
                                recovered_single_use_inputs: recovered,
                            }));
                        }
                    }
                }
            }
        }

        if params.folded_plan.has_compensable_stages() {
            run_fresh_finalization(
                deps,
                &params,
                &mut input,
                &mut tracker,
                &mut finalizer_outputs,
                started_at_unix_millis,
            )
            .await?;
        }

        let completed_at_unix_millis = match read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.run_idempotency_key,
            SagaExecutionPhase::Finalization,
            None,
        ) {
            Ok(ts) => ts,
            Err(clock_err) => {
                let disposition = if tracker.provisionally_committed.is_empty() {
                    OrchestratorFailureDisposition::PreEffectFailure
                } else {
                    OrchestratorFailureDisposition::AmbiguousInFlightFailure
                };
                return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                    trigger_stage: StageFailureContext {
                        stage_id: fallback_stage_id(),
                        family: OrchestratorFamilyIdentifier::Clock,
                        stage_idempotency_key: None,
                    },
                    run_idempotency_key: Some(params.run_idempotency_key),
                    disposition,
                    observed_settlement: None,
                    trigger_source: clock_err,
                    compensation_failures: Vec::new(),
                    recovered_single_use_inputs: Vec::new(),
                }));
            }
        };

        let erasure_receipts = if let (Some(cipher_deps), Some(at_rest_cfg)) =
            (deps.at_rest_cipher, params.at_rest_custody.as_ref())
        {
            erase_sealed_in_flight_inputs(
                cipher_deps,
                at_rest_cfg,
                sealed_records,
                AtRestErasureReason::Claimed,
                completed_at_unix_millis,
            )
            .await
        } else {
            Vec::new()
        };

        Ok(SagaRunOutput {
            plan_name: params.folded_plan.plan_name().clone(),
            run_idempotency_key: params.run_idempotency_key,
            completion_status: SagaCompletionStatus::Finished,
            active_fencing_token: tracker.active_fencing_token,
            final_progress: tracker.current_progress,
            stage_outputs,
            compensation_outputs,
            finalizer_outputs,
            custody_commit_receipts,
            erasure_receipts,
            started_at_unix_millis,
            completed_at_unix_millis,
        })
    })
}
