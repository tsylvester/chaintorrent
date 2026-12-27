//! Preflight validation, progress tracking, and reverse-topological compensation helpers for [`super::runner_fresh`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    SagaEscalationState, SagaRunLifecycleState, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use idempotency_store_port::port::SagaCheckpointTransition;

use crate::error::{
    CompensationStageFailure, CompensationStageFailureParams, MAX_COMPENSATION_FAILURE_COUNT,
    MAX_RECOVERED_SINGLE_USE_INPUT_COUNT, OrchestratorError, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, StageFailureContext, StageId,
};

use super::clock_and_custody::{
    BoxedOpaqueError, BuildOrchestratorErrorInput, box_opaque_error, build_orchestrator_error,
    check_drain_deadline, checkpoint_saga_run, derive_stage_child_key,
    drain_queued_inputs_for_failure, fallback_stage_id,
};
use super::dispatch::{DispatchedStageFailure, dispatch_stage_invocation};
use super::interface::{
    FreshSagaRunInput, MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE, MAX_SAGA_COMPENSABLE_STAGES,
    QueuedSingleUseInputMap, SagaCustodyConfig, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunnerInternalError, SagaRunnerParams, StageInvocationMap, StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;

pub(super) struct SagaProgressTracker {
    pub(super) active_fencing_token: Option<FencingToken>,
    pub(super) current_progress: Option<SagaRunProgressRecord>,
    pub(super) entries_by_stage: BTreeMap<StageId, SagaStageProgressEntry>,
    pub(super) provisionally_committed: BTreeSet<StageId>,
    pub(super) stage_topo_indices: BTreeMap<StageId, u16>,
    pub(super) compensable_stage_count: u16,
}

impl SagaProgressTracker {
    pub(super) fn new(params: &SagaRunnerParams<'_>) -> Self {
        let mut stage_topo_indices = BTreeMap::new();
        for (idx, stage_id) in params
            .folded_plan
            .topological_stage_order()
            .iter()
            .enumerate()
        {
            if let Ok(topo_u16) = u16::try_from(idx) {
                stage_topo_indices.insert(stage_id.clone(), topo_u16);
            }
        }
        let compensable_stage_count =
            u16::try_from(params.folded_plan.compensable_stage_order().len()).unwrap_or(u16::MAX);
        Self {
            active_fencing_token: None,
            current_progress: None,
            entries_by_stage: BTreeMap::new(),
            provisionally_committed: BTreeSet::new(),
            stage_topo_indices,
            compensable_stage_count,
        }
    }

    fn ordered_entries(&self) -> Vec<SagaStageProgressEntry> {
        let mut entries: Vec<SagaStageProgressEntry> =
            self.entries_by_stage.values().copied().collect();
        entries.sort_by_key(|entry| entry.topological_index());
        entries
    }

    pub(super) fn build_record(
        &self,
        custody: &SagaCustodyConfig,
        run_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        updated_at_unix_millis: u64,
        lifecycle_state: SagaRunLifecycleState,
        escalation_state: SagaEscalationState,
    ) -> Result<SagaRunProgressRecord, BoxedOpaqueError> {
        let clamped_time = updated_at_unix_millis.max(run_key.issued_at_unix_millis());
        SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
            record_version: custody.record_version,
            namespace: custody.store_plan_params.namespace().clone(),
            run_key,
            fencing_token,
            updated_at_unix_millis: clamped_time,
            lifecycle_state,
            escalation_state,
            compensable_stages: self.ordered_entries(),
        })
        .map_err(|_| -> BoxedOpaqueError {
            Box::new(SagaRunnerInternalError {
                kind: SagaInternalFailureKind::SagaProgressRecordBuild,
                phase: SagaExecutionPhase::Forward,
                stage_id: None,
                family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
            })
        })
    }
}

fn preflight_fresh_error(
    run_key: Option<StageIdempotencyKey>,
    kind: SagaInternalFailureKind,
    stage_id: Option<StageId>,
    family: Option<OrchestratorFamilyIdentifier>,
    queued: &mut QueuedSingleUseInputMap,
) -> OrchestratorError {
    let recovered = drain_queued_inputs_for_failure(
        queued,
        OrchestratorFailureDisposition::PreEffectFailure,
        None,
        Vec::new(),
    );
    build_orchestrator_error(BuildOrchestratorErrorInput {
        trigger_stage: StageFailureContext {
            stage_id: stage_id.clone().unwrap_or_else(fallback_stage_id),
            family: family.unwrap_or(OrchestratorFamilyIdentifier::IdempotencyStore),
            stage_idempotency_key: None,
        },
        run_idempotency_key: run_key,
        disposition: OrchestratorFailureDisposition::PreEffectFailure,
        observed_settlement: None,
        trigger_source: Box::new(SagaRunnerInternalError {
            kind,
            phase: SagaExecutionPhase::Preflight,
            stage_id,
            family,
        }),
        compensation_failures: Vec::new(),
        recovered_single_use_inputs: recovered,
    })
}

pub(super) fn validate_fresh_preflight(
    deps: &SagaRunnerDeps<'_>,
    params: &SagaRunnerParams<'_>,
    input: &mut FreshSagaRunInput<'_>,
) -> Result<(), OrchestratorError> {
    if params.run_idempotency_key.scope_kind() != IdempotencyScopeKind::SagaRun {
        return Err(preflight_fresh_error(
            None,
            SagaInternalFailureKind::InvalidRunKeyScope,
            None,
            None,
            &mut input.queued_single_use_inputs,
        ));
    }

    if params.folded_plan.compensable_stage_order().len() > MAX_SAGA_COMPENSABLE_STAGES {
        return Err(preflight_fresh_error(
            Some(params.run_idempotency_key),
            SagaInternalFailureKind::CompensableStageLimitExceeded,
            None,
            None,
            &mut input.queued_single_use_inputs,
        ));
    }

    let mut total_queued: usize = 0;
    let mut requires_at_rest = false;
    for (stage_id, items) in &input.queued_single_use_inputs {
        if items.len() > MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE {
            return Err(preflight_fresh_error(
                Some(params.run_idempotency_key),
                SagaInternalFailureKind::QueuedSingleUseLimitExceeded,
                Some(stage_id.clone()),
                None,
                &mut input.queued_single_use_inputs,
            ));
        }
        let Some(next_total) = total_queued.checked_add(items.len()) else {
            return Err(preflight_fresh_error(
                Some(params.run_idempotency_key),
                SagaInternalFailureKind::QueuedSingleUseLimitExceeded,
                Some(stage_id.clone()),
                None,
                &mut input.queued_single_use_inputs,
            ));
        };
        if next_total > MAX_RECOVERED_SINGLE_USE_INPUT_COUNT {
            return Err(preflight_fresh_error(
                Some(params.run_idempotency_key),
                SagaInternalFailureKind::QueuedSingleUseLimitExceeded,
                Some(stage_id.clone()),
                None,
                &mut input.queued_single_use_inputs,
            ));
        }
        total_queued = next_total;
        if items.iter().any(|item| item.encrypt_in_flight) {
            requires_at_rest = true;
        }
    }

    if params.folded_plan.has_compensable_stages()
        && (deps.idempotency_store.is_none() || params.saga_custody.is_none())
    {
        return Err(preflight_fresh_error(
            Some(params.run_idempotency_key),
            SagaInternalFailureKind::MissingSagaCustodyConfig,
            None,
            Some(OrchestratorFamilyIdentifier::IdempotencyStore),
            &mut input.queued_single_use_inputs,
        ));
    }

    if requires_at_rest && (deps.at_rest_cipher.is_none() || params.at_rest_custody.is_none()) {
        return Err(preflight_fresh_error(
            Some(params.run_idempotency_key),
            SagaInternalFailureKind::MissingAtRestCipherConfig,
            None,
            Some(OrchestratorFamilyIdentifier::AtRestCipher),
            &mut input.queued_single_use_inputs,
        ));
    }

    Ok(())
}

type ReverseCompensationReturn =
    Result<Vec<CompensationStageFailure>, (BoxedOpaqueError, Vec<CompensationStageFailure>)>;
type ReverseCompensationFuture<'b> =
    Pin<Box<dyn Future<Output = ReverseCompensationReturn> + Send + 'b>>;

pub(super) fn run_reverse_compensation<'a, 'b>(
    deps: &'a SagaRunnerDeps<'a>,
    params: &'b SagaRunnerParams<'a>,
    tracker: &'b mut SagaProgressTracker,
    compensation_invocations: &'b mut StageInvocationMap<'a>,
    compensation_outputs: &'b mut StageOutputMap,
    now_unix_millis: u64,
) -> ReverseCompensationFuture<'b>
where
    'a: 'b,
{
    Box::pin(async move {
        let mut comp_failures: Vec<CompensationStageFailure> = Vec::new();
        let Some(store_deps) = deps.idempotency_store else {
            return Ok(comp_failures);
        };
        let Some(custody) = params.saga_custody.as_ref() else {
            return Ok(comp_failures);
        };
        let Some(token) = tracker.active_fencing_token else {
            return Ok(comp_failures);
        };

        if let Ok(record) = tracker.build_record(
            custody,
            params.run_idempotency_key,
            token,
            now_unix_millis,
            SagaRunLifecycleState::CompensatingReverse,
            SagaEscalationState::Clear,
        ) && let Ok(resp) = checkpoint_saga_run(
            store_deps,
            custody,
            params.run_idempotency_key,
            now_unix_millis,
            tracker.compensable_stage_count,
            SagaCheckpointTransition::FencedUpdate(Box::new(record)),
        )
        .await
        {
            tracker.active_fencing_token = Some(resp.active_fencing_token);
            tracker.current_progress = Some(resp.progress_record);
        }

        for comp_stage_id in params.folded_plan.reverse_compensable_stage_order() {
            if !tracker.provisionally_committed.contains(comp_stage_id) {
                continue;
            }
            match check_drain_deadline(
                deps.clock,
                params.clock_config,
                params.run_idempotency_key,
                params.drain_deadline,
                SagaExecutionPhase::Compensation,
                Some(comp_stage_id.clone()),
            ) {
                Ok(true) => {
                    return Err((
                        box_opaque_error(SagaRunnerInternalError {
                            kind: SagaInternalFailureKind::DrainDeadlineElapsed,
                            phase: SagaExecutionPhase::DrainAbandoned,
                            stage_id: Some(comp_stage_id.clone()),
                            family: params
                                .folded_plan
                                .stage(comp_stage_id)
                                .map(|stage| stage.family()),
                        }),
                        comp_failures,
                    ));
                }
                Ok(false) => {}
                Err(clock_err) => return Err((clock_err, comp_failures)),
            }

            let Some(folded_stage) = params.folded_plan.stage(comp_stage_id) else {
                continue;
            };
            let expected_family = folded_stage.family();
            let comp_key = derive_stage_child_key(
                params.run_idempotency_key,
                IdempotencyScopeKind::SagaCompensation,
                comp_stage_id,
                0xB1_u8,
            );

            if let Some(existing) = tracker.entries_by_stage.get(comp_stage_id).copied()
                && let Ok(updated_entry) =
                    SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                        topological_index: existing.topological_index(),
                        stage_key: existing.stage_key(),
                        compensation_key: comp_key.or(existing.compensation_key()),
                        finalizer_key: existing.finalizer_key(),
                        progress_state: SagaStageProgressState::CompensationInFlight,
                    })
            {
                tracker
                    .entries_by_stage
                    .insert(comp_stage_id.clone(), updated_entry);
            }
            let (checkpoint_lifecycle, checkpoint_escalation) = if comp_failures.is_empty() {
                (
                    SagaRunLifecycleState::CompensatingReverse,
                    SagaEscalationState::Clear,
                )
            } else {
                (
                    SagaRunLifecycleState::EscalatedUnresolvable,
                    SagaEscalationState::PendingOperatorAlert,
                )
            };
            if let Some(cur_token) = tracker.active_fencing_token
                && let Ok(record) = tracker.build_record(
                    custody,
                    params.run_idempotency_key,
                    cur_token,
                    now_unix_millis,
                    checkpoint_lifecycle,
                    checkpoint_escalation,
                )
                && let Ok(resp) = checkpoint_saga_run(
                    store_deps,
                    custody,
                    params.run_idempotency_key,
                    now_unix_millis,
                    tracker.compensable_stage_count,
                    SagaCheckpointTransition::FencedUpdate(Box::new(record)),
                )
                .await
            {
                tracker.active_fencing_token = Some(resp.active_fencing_token);
                tracker.current_progress = Some(resp.progress_record);
            }

            let dispatch_result = match compensation_invocations.remove(comp_stage_id) {
                Some(inv) if inv.family() == expected_family => {
                    dispatch_stage_invocation(
                        deps,
                        SagaExecutionPhase::Compensation,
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
                        phase: SagaExecutionPhase::Compensation,
                        stage_id: Some(comp_stage_id.clone()),
                        family: Some(expected_family),
                    }),
                    recovered_wrappers: Vec::new(),
                }),
            };

            match dispatch_result {
                Ok(output) => {
                    compensation_outputs.insert(comp_stage_id.clone(), output);
                    if let Some(existing) = tracker.entries_by_stage.get(comp_stage_id).copied()
                        && let Ok(updated_entry) = SagaStageProgressEntry::try_new(
                            SagaStageProgressEntryConstructorParams {
                                topological_index: existing.topological_index(),
                                stage_key: existing.stage_key(),
                                compensation_key: comp_key.or(existing.compensation_key()),
                                finalizer_key: existing.finalizer_key(),
                                progress_state: SagaStageProgressState::Compensated,
                            },
                        )
                    {
                        tracker
                            .entries_by_stage
                            .insert(comp_stage_id.clone(), updated_entry);
                    }
                }
                Err(comp_err) => {
                    if comp_failures.len() < MAX_COMPENSATION_FAILURE_COUNT
                        && let Ok(failure) =
                            CompensationStageFailure::try_new(CompensationStageFailureParams {
                                stage_id: comp_stage_id.clone(),
                                family: expected_family,
                                stage_idempotency_key: comp_key,
                                source: comp_err.source,
                            })
                    {
                        comp_failures.push(failure);
                    }
                    if let Some(existing) = tracker.entries_by_stage.get(comp_stage_id).copied()
                        && let Ok(updated_entry) = SagaStageProgressEntry::try_new(
                            SagaStageProgressEntryConstructorParams {
                                topological_index: existing.topological_index(),
                                stage_key: existing.stage_key(),
                                compensation_key: comp_key.or(existing.compensation_key()),
                                finalizer_key: existing.finalizer_key(),
                                progress_state: SagaStageProgressState::CompensationUnresolvable,
                            },
                        )
                    {
                        tracker
                            .entries_by_stage
                            .insert(comp_stage_id.clone(), updated_entry);
                    }
                    if let Some(cur_token) = tracker.active_fencing_token
                        && let Ok(record) = tracker.build_record(
                            custody,
                            params.run_idempotency_key,
                            cur_token,
                            now_unix_millis,
                            SagaRunLifecycleState::EscalatedUnresolvable,
                            SagaEscalationState::PendingOperatorAlert,
                        )
                        && let Ok(resp) = checkpoint_saga_run(
                            store_deps,
                            custody,
                            params.run_idempotency_key,
                            now_unix_millis,
                            tracker.compensable_stage_count,
                            SagaCheckpointTransition::FencedUpdate(Box::new(record)),
                        )
                        .await
                    {
                        tracker.active_fencing_token = Some(resp.active_fencing_token);
                        tracker.current_progress = Some(resp.progress_record);
                    }
                }
            }
        }

        if comp_failures.is_empty()
            && let Some(cur_token) = tracker.active_fencing_token
            && let Ok(record) = tracker.build_record(
                custody,
                params.run_idempotency_key,
                cur_token,
                now_unix_millis,
                SagaRunLifecycleState::CompensatedAborted,
                SagaEscalationState::Clear,
            )
            && let Ok(resp) = checkpoint_saga_run(
                store_deps,
                custody,
                params.run_idempotency_key,
                now_unix_millis,
                tracker.compensable_stage_count,
                SagaCheckpointTransition::FencedUpdate(Box::new(record)),
            )
            .await
        {
            tracker.active_fencing_token = Some(resp.active_fencing_token);
            tracker.current_progress = Some(resp.progress_record);
        }

        Ok(comp_failures)
    })
}
