//! Post-refusal-window forward finalization helper for [`super::runner_fresh`].

use std::future::Future;
use std::pin::Pin;

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use idempotency_store_port::declaration::{
    SagaEscalationState, SagaRunLifecycleState, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::port::SagaCheckpointTransition;

use crate::error::{
    OrchestratorError, OrchestratorFailureDisposition, OrchestratorFamilyIdentifier,
    StageFailureContext, StageId,
};

use super::clock_and_custody::{
    BuildOrchestratorErrorInput, SealedInFlightCiphertext, build_orchestrator_error,
    check_drain_deadline, checkpoint_saga_run, derive_stage_child_key,
    drain_queued_inputs_for_failure, erase_sealed_in_flight_inputs, read_wall_clock_millis,
    seal_in_flight_single_use_input,
};
use super::dispatch::{DispatchedStageFailure, dispatch_stage_invocation};
use super::interface::{
    FreshSagaRunInput, QueuedSingleUseInput, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunnerInternalError, SagaRunnerParams, StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;
use super::runner_fresh_helpers::SagaProgressTracker;

type SealQueuedReturn =
    Result<(Vec<SealedInFlightCiphertext>, Vec<SingleUseCommitReceipt>), OrchestratorError>;
type SealQueuedFuture<'b> = Pin<Box<dyn Future<Output = SealQueuedReturn> + Send + 'b>>;
type FreshFinalizationFuture<'b> =
    Pin<Box<dyn Future<Output = Result<(), OrchestratorError>> + Send + 'b>>;

pub(super) fn seal_queued_in_flight_inputs<'a, 'b>(
    deps: &'a SagaRunnerDeps<'a>,
    params: &'b SagaRunnerParams<'a>,
    input: &'b mut FreshSagaRunInput<'a>,
    tracker: &'b SagaProgressTracker,
    started_at_unix_millis: u64,
) -> SealQueuedFuture<'b>
where
    'a: 'b,
{
    Box::pin(async move {
        let mut sealed_records: Vec<SealedInFlightCiphertext> = Vec::new();
        let mut custody_commit_receipts: Vec<SingleUseCommitReceipt> = Vec::new();
        let (Some(cipher_deps), Some(at_rest_cfg)) =
            (deps.at_rest_cipher, params.at_rest_custody.as_ref())
        else {
            return Ok((sealed_records, custody_commit_receipts));
        };

        let stage_ids: Vec<StageId> = input.queued_single_use_inputs.keys().cloned().collect();
        let active_token = tracker
            .active_fencing_token
            .unwrap_or_else(FencingToken::initial);
        for stage_id in stage_ids {
            let Some(items) = input.queued_single_use_inputs.remove(&stage_id) else {
                continue;
            };
            let mut kept_unsealed: Vec<QueuedSingleUseInput> = Vec::new();
            let mut iter = items.into_iter();
            while let Some(item) = iter.next() {
                if !item.encrypt_in_flight {
                    kept_unsealed.push(item);
                    continue;
                }
                let stage_key = derive_stage_child_key(
                    params.run_idempotency_key,
                    IdempotencyScopeKind::StageExecution,
                    &stage_id,
                    0xA1_u8,
                )
                .unwrap_or(params.run_idempotency_key);
                match seal_in_flight_single_use_input(
                    cipher_deps,
                    at_rest_cfg,
                    stage_key,
                    active_token,
                    started_at_unix_millis,
                    item.custody_slot_index,
                    item.wrapper,
                )
                .await
                {
                    Ok((sealed, commit_receipt)) => {
                        sealed_records.push(sealed);
                        if let Some(receipt) = commit_receipt {
                            custody_commit_receipts.push(receipt);
                        }
                    }
                    Err(cipher_fail) => {
                        for remaining in iter {
                            kept_unsealed.push(remaining);
                        }
                        if !kept_unsealed.is_empty() {
                            input
                                .queued_single_use_inputs
                                .insert(stage_id.clone(), kept_unsealed);
                        }
                        if let (Some(store_deps), Some(custody), Some(tok)) = (
                            deps.idempotency_store,
                            params.saga_custody.as_ref(),
                            tracker.active_fencing_token,
                        ) && let Ok(record) = tracker.build_record(
                            custody,
                            params.run_idempotency_key,
                            tok,
                            started_at_unix_millis,
                            SagaRunLifecycleState::CompensatedAborted,
                            SagaEscalationState::Clear,
                        ) {
                            let _ = checkpoint_saga_run(
                                store_deps,
                                custody,
                                params.run_idempotency_key,
                                started_at_unix_millis,
                                tracker.compensable_stage_count,
                                SagaCheckpointTransition::FencedUpdate(Box::new(record)),
                            )
                            .await;
                        }
                        let _ = erase_sealed_in_flight_inputs(
                            cipher_deps,
                            at_rest_cfg,
                            sealed_records,
                            AtRestErasureReason::CompensationPurged,
                            started_at_unix_millis,
                        )
                        .await;
                        let recovered = drain_queued_inputs_for_failure(
                            &mut input.queued_single_use_inputs,
                            cipher_fail.disposition,
                            Some(&stage_id),
                            cipher_fail.recovered_wrapper.into_iter().collect(),
                        );
                        return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                            trigger_stage: StageFailureContext {
                                stage_id,
                                family: OrchestratorFamilyIdentifier::AtRestCipher,
                                stage_idempotency_key: Some(stage_key),
                            },
                            run_idempotency_key: Some(params.run_idempotency_key),
                            disposition: cipher_fail.disposition,
                            observed_settlement: cipher_fail.observed_settlement,
                            trigger_source: cipher_fail.error,
                            compensation_failures: Vec::new(),
                            recovered_single_use_inputs: recovered,
                        }));
                    }
                }
            }
            if !kept_unsealed.is_empty() {
                input
                    .queued_single_use_inputs
                    .insert(stage_id, kept_unsealed);
            }
        }
        Ok((sealed_records, custody_commit_receipts))
    })
}

pub(super) fn run_fresh_finalization<'a, 'b>(
    deps: &'a SagaRunnerDeps<'a>,
    params: &'b SagaRunnerParams<'a>,
    input: &'b mut FreshSagaRunInput<'a>,
    tracker: &'b mut SagaProgressTracker,
    finalizer_outputs: &'b mut StageOutputMap,
    started_at_unix_millis: u64,
) -> FreshFinalizationFuture<'b>
where
    'a: 'b,
{
    Box::pin(async move {
        let fin_ts = read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.run_idempotency_key,
            SagaExecutionPhase::Finalization,
            None,
        )
        .unwrap_or(started_at_unix_millis);

        if let (Some(store_deps), Some(custody), Some(tok)) = (
            deps.idempotency_store,
            params.saga_custody.as_ref(),
            tracker.active_fencing_token,
        ) && let Ok(record) = tracker.build_record(
            custody,
            params.run_idempotency_key,
            tok,
            fin_ts,
            SagaRunLifecycleState::Finalizing,
            SagaEscalationState::Clear,
        ) && let Ok(resp) = checkpoint_saga_run(
            store_deps,
            custody,
            params.run_idempotency_key,
            fin_ts,
            tracker.compensable_stage_count,
            SagaCheckpointTransition::FencedUpdate(Box::new(record)),
        )
        .await
        {
            tracker.active_fencing_token = Some(resp.active_fencing_token);
            tracker.current_progress = Some(resp.progress_record);
        }

        for fin_stage_id in params.folded_plan.compensable_stage_order() {
            let Some(folded_stage) = params.folded_plan.stage(fin_stage_id) else {
                continue;
            };
            let expected_family = folded_stage.family();

            match check_drain_deadline(
                deps.clock,
                params.clock_config,
                params.run_idempotency_key,
                params.drain_deadline,
                SagaExecutionPhase::Finalization,
                Some(fin_stage_id.clone()),
            ) {
                Ok(true) => {
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                        Some(fin_stage_id),
                        Vec::new(),
                    );
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fin_stage_id.clone(),
                            family: expected_family,
                            stage_idempotency_key: None,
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
                        recovered_single_use_inputs: recovered,
                    }));
                }
                Ok(false) => {}
                Err(clock_err) => {
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                        Some(fin_stage_id),
                        Vec::new(),
                    );
                    return Err(build_orchestrator_error(BuildOrchestratorErrorInput {
                        trigger_stage: StageFailureContext {
                            stage_id: fin_stage_id.clone(),
                            family: OrchestratorFamilyIdentifier::Clock,
                            stage_idempotency_key: None,
                        },
                        run_idempotency_key: Some(params.run_idempotency_key),
                        disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                        observed_settlement: None,
                        trigger_source: clock_err,
                        compensation_failures: Vec::new(),
                        recovered_single_use_inputs: recovered,
                    }));
                }
            }

            let fin_key = derive_stage_child_key(
                params.run_idempotency_key,
                IdempotencyScopeKind::SagaFinalizer,
                fin_stage_id,
                0xB2_u8,
            );
            if let Some(existing) = tracker.entries_by_stage.get(fin_stage_id).copied()
                && let Ok(updated_entry) =
                    SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                        topological_index: existing.topological_index(),
                        stage_key: existing.stage_key(),
                        compensation_key: existing.compensation_key(),
                        finalizer_key: fin_key.or(existing.finalizer_key()),
                        progress_state: SagaStageProgressState::FinalizerInFlight,
                    })
            {
                tracker
                    .entries_by_stage
                    .insert(fin_stage_id.clone(), updated_entry);
            }
            if let (Some(store_deps), Some(custody), Some(tok)) = (
                deps.idempotency_store,
                params.saga_custody.as_ref(),
                tracker.active_fencing_token,
            ) && let Ok(record) = tracker.build_record(
                custody,
                params.run_idempotency_key,
                tok,
                fin_ts,
                SagaRunLifecycleState::Finalizing,
                SagaEscalationState::Clear,
            ) && let Ok(resp) = checkpoint_saga_run(
                store_deps,
                custody,
                params.run_idempotency_key,
                fin_ts,
                tracker.compensable_stage_count,
                SagaCheckpointTransition::FencedUpdate(Box::new(record)),
            )
            .await
            {
                tracker.active_fencing_token = Some(resp.active_fencing_token);
                tracker.current_progress = Some(resp.progress_record);
            }

            let fin_result = match input.finalizer_invocations.remove(fin_stage_id) {
                Some(inv) if inv.family() == expected_family => {
                    dispatch_stage_invocation(
                        deps,
                        SagaExecutionPhase::Finalization,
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
                        phase: SagaExecutionPhase::Finalization,
                        stage_id: Some(fin_stage_id.clone()),
                        family: Some(expected_family),
                    }),
                    recovered_wrappers: Vec::new(),
                }),
            };

            match fin_result {
                Ok(output) => {
                    finalizer_outputs.insert(fin_stage_id.clone(), output);
                    if let Some(existing) = tracker.entries_by_stage.get(fin_stage_id).copied()
                        && let Ok(updated_entry) = SagaStageProgressEntry::try_new(
                            SagaStageProgressEntryConstructorParams {
                                topological_index: existing.topological_index(),
                                stage_key: existing.stage_key(),
                                compensation_key: existing.compensation_key(),
                                finalizer_key: fin_key.or(existing.finalizer_key()),
                                progress_state: SagaStageProgressState::Finalized,
                            },
                        )
                    {
                        tracker
                            .entries_by_stage
                            .insert(fin_stage_id.clone(), updated_entry);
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
                    let recovered = drain_queued_inputs_for_failure(
                        &mut input.queued_single_use_inputs,
                        disposition,
                        Some(fin_stage_id),
                        Vec::new(),
                    );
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
                        recovered_single_use_inputs: recovered,
                    }));
                }
            }
        }

        if let (Some(store_deps), Some(custody), Some(tok)) = (
            deps.idempotency_store,
            params.saga_custody.as_ref(),
            tracker.active_fencing_token,
        ) && let Ok(record) = tracker.build_record(
            custody,
            params.run_idempotency_key,
            tok,
            fin_ts,
            SagaRunLifecycleState::Completed,
            SagaEscalationState::Clear,
        ) && let Ok(resp) = checkpoint_saga_run(
            store_deps,
            custody,
            params.run_idempotency_key,
            fin_ts,
            tracker.compensable_stage_count,
            SagaCheckpointTransition::FencedUpdate(Box::new(record)),
        )
        .await
        {
            tracker.active_fencing_token = Some(resp.active_fencing_token);
            tracker.current_progress = Some(resp.progress_record);
        }

        Ok(())
    })
}
