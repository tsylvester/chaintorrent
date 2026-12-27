//! Bounded `SagaRunsBatch` and `StageLeasesBatch` sweep execution helpers for [`super::pass`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, SagaEscalationState, SagaRunLifecycleState, SagaStageProgressState,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{LapsedRecordEntry, LapsedSagaRunSummary};
use operator_escalation_port::declaration::{
    CompensationStepSummary, CustodiedMaterialSummary, DegradedDependencyKind,
    EscalatedCapabilityKind, EscalatedDurableJobState, OperatorEscalationIncidentKind,
    OperatorRecoveryAction,
};

use crate::error::{OrchestratorError, OrchestratorFailureDisposition};
use crate::saga_runner::{
    SagaExecutionMode, SagaInternalFailureKind, SagaRunnerInternalError, SagaRunnerPayload,
    run_saga,
};

use super::escalation::{
    EscalationDispatchRequest, SagaAlertCheckpointContext, dispatch_escalation_outcome,
    project_custodied_material,
};
use super::interface::{
    CompleterDeps, CompleterInternalError, CompleterInternalFailureKind, CompleterParams,
    CompleterPassTargetKind, CompleterRecordEntry, CompleterRecordOutcome,
    CompleterUnresolvableCause, MAX_COMPLETER_COMPENSATION_STEPS, SagaRunsSweepInput,
    StageLeasesSweepInput,
};
use super::pass_helpers::{
    append_deferred_drain_entry, check_drain_deadline, fallback_input_fingerprint,
    internal_orchestrator_error, scan_lapsed_page,
};
use super::stage_dispatch::{StageDispatchContext, dispatch_stage_invocation};

fn make_entry(
    record_key: StageIdempotencyKey,
    table_kind: IdempotencyRecordTableKind,
    family: Option<super::interface::CompleterIrreversibleFamilyIdentifier>,
    lapsed_fencing_token: boundary_wrappers::idempotency_primitives::FencingToken,
    outcome: CompleterRecordOutcome,
) -> CompleterRecordEntry {
    CompleterRecordEntry {
        record_key,
        table_kind,
        family,
        lapsed_fencing_token: Some(lapsed_fencing_token),
        outcome,
    }
}

pub(super) struct SweepOutcome {
    pub(super) store_observed_at_unix_millis: Option<u64>,
    pub(super) next_cursor: Option<StageIdempotencyKey>,
    pub(super) drain_deadline_reached: bool,
    pub(super) entries: Vec<CompleterRecordEntry>,
}

fn build_saga_compensation_steps(
    summary: &LapsedSagaRunSummary,
    orch_err: Option<&OrchestratorError>,
) -> Vec<CompensationStepSummary> {
    let mut steps = Vec::new();
    if let Some(err) = orch_err {
        for comp in err.compensation_failures() {
            if let Some(step_key) = comp.stage_idempotency_key().copied() {
                steps.push(CompensationStepSummary {
                    step_key,
                    fencing_token: summary.lapsed_fencing_token,
                    failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                    observed_settlement_fact: None,
                });
                if steps.len() >= MAX_COMPLETER_COMPENSATION_STEPS {
                    return steps;
                }
            }
        }
    }
    if steps.is_empty() {
        for stage in summary.progress_record.compensable_stages() {
            if (stage.progress_state() == SagaStageProgressState::CompensationUnresolvable
                || stage.progress_state() == SagaStageProgressState::CompensationInFlight)
                && let Some(comp_key) = stage.compensation_key()
            {
                steps.push(CompensationStepSummary {
                    step_key: comp_key,
                    fencing_token: summary.lapsed_fencing_token,
                    failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                    observed_settlement_fact: None,
                });
                if steps.len() >= MAX_COMPLETER_COMPENSATION_STEPS {
                    break;
                }
            }
        }
    }
    steps
}

struct SagaEscalationInput {
    summary: LapsedSagaRunSummary,
    run_saga_ran: bool,
    degraded_override: Option<DegradedDependencyKind>,
    recovery_override: Option<OperatorRecoveryAction>,
    orch_err: Option<OrchestratorError>,
    fallback_internal: Option<CompleterInternalError>,
    now_unix_millis: u64,
}

async fn escalate_saga_summary(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    input: SagaEscalationInput,
) -> CompleterRecordOutcome {
    let SagaEscalationInput {
        summary,
        run_saga_ran,
        degraded_override,
        recovery_override,
        orch_err,
        fallback_internal,
        now_unix_millis,
    } = input;
    let run_key = summary.progress_record.run_key();
    let compensation_steps = build_saga_compensation_steps(&summary, orch_err.as_ref());
    let (incident_kind, durable_job_state) = if !compensation_steps.is_empty() {
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalatedDurableJobState::CompensationHalted,
        )
    } else if summary.progress_record.lifecycle_state() == SagaRunLifecycleState::Finalizing {
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalatedDurableJobState::FinalizerBlocked,
        )
    } else {
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalatedDurableJobState::LapsedInFlightUnresolvable,
        )
    };
    let cause = if let Some(err) = orch_err {
        CompleterUnresolvableCause::OpaqueError(Box::new(err))
    } else if let Some(internal) = fallback_internal {
        CompleterUnresolvableCause::OpaqueError(Box::new(internal))
    } else {
        CompleterUnresolvableCause::OpaqueError(Box::new(CompleterInternalError {
            kind: CompleterInternalFailureKind::MissingSagaBinding,
            target_kind: CompleterPassTargetKind::SagaRunsBatch,
            family: None,
            record_key: Some(run_key),
        }))
    };
    let req = EscalationDispatchRequest {
        record_key: run_key,
        fencing_token: summary.lapsed_fencing_token,
        input_fingerprint: fallback_input_fingerprint(run_key),
        incident_kind,
        failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
        degraded_dependency: degraded_override.unwrap_or(DegradedDependencyKind::DurableStore),
        durable_job_state,
        recovery_action: recovery_override.unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        observed_settlement_fact: None,
        custodied_material: CustodiedMaterialSummary {
            custodied_secret_form: None,
            custodied_single_use_form: None,
            content_commitment: None,
        },
        compensation_steps,
        unresolvable_cause: cause,
        saga_checkpoint: Some(SagaAlertCheckpointContext {
            summary,
            run_saga_ran,
        }),
    };
    dispatch_escalation_outcome(deps, params, req, now_unix_millis).await
}

pub(super) async fn run_saga_runs_sweep<'a>(
    deps: &'a CompleterDeps<'a>,
    params: &CompleterParams,
    mut sweep: SagaRunsSweepInput<'a>,
    started_at_unix_millis: u64,
) -> Result<SweepOutcome, OrchestratorError> {
    let target_kind = CompleterPassTargetKind::SagaRunsBatch;
    let table_kind = IdempotencyRecordTableKind::SagaRuns;
    let listed = scan_lapsed_page(
        deps,
        params,
        table_kind,
        target_kind,
        sweep.resume_after_key,
        sweep.filter,
        started_at_unix_millis,
    )
    .await?;
    let Some(runner_deps) = deps.saga_runner else {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::MissingSagaRunnerDeps,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    };

    let mut entries = Vec::new();
    let mut drain_deadline_reached = false;
    let mut iter = listed.entries.into_iter();
    while let Some(entry) = iter.next() {
        let clock_disp = if entries.is_empty() {
            OrchestratorFailureDisposition::PreEffectFailure
        } else {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        };
        if check_drain_deadline(deps, params, target_kind, clock_disp)? {
            drain_deadline_reached = true;
            append_deferred_drain_entry(&mut entries, entry, table_kind);
            for remaining in iter {
                append_deferred_drain_entry(&mut entries, remaining, table_kind);
            }
            break;
        }
        match entry {
            LapsedRecordEntry::SagaRun(summary) => {
                let run_key = summary.progress_record.run_key();
                let lapsed_tok = summary.lapsed_fencing_token;
                if summary.progress_record.lifecycle_state()
                    == SagaRunLifecycleState::EscalatedUnresolvable
                    && summary.progress_record.escalation_state()
                        == SagaEscalationState::AlertDispatched
                {
                    entries.push(make_entry(
                        run_key,
                        table_kind,
                        None,
                        lapsed_tok,
                        CompleterRecordOutcome::AlreadyEscalatedDispatched,
                    ));
                    continue;
                }
                if summary.progress_record.lifecycle_state()
                    == SagaRunLifecycleState::EscalatedUnresolvable
                    && summary.progress_record.escalation_state()
                        == SagaEscalationState::PendingOperatorAlert
                {
                    let outcome = escalate_saga_summary(
                        deps,
                        params,
                        SagaEscalationInput {
                            summary: *summary,
                            run_saga_ran: false,
                            degraded_override: None,
                            recovery_override: None,
                            orch_err: None,
                            fallback_internal: None,
                            now_unix_millis: started_at_unix_millis,
                        },
                    )
                    .await;
                    entries.push(make_entry(run_key, table_kind, None, lapsed_tok, outcome));
                    continue;
                }
                let Some(binding) = sweep.saga_bindings.remove(&run_key) else {
                    let outcome = escalate_saga_summary(
                        deps,
                        params,
                        SagaEscalationInput {
                            summary: *summary,
                            run_saga_ran: false,
                            degraded_override: None,
                            recovery_override: None,
                            orch_err: None,
                            fallback_internal: Some(CompleterInternalError {
                                kind: CompleterInternalFailureKind::MissingSagaBinding,
                                target_kind,
                                family: None,
                                record_key: Some(run_key),
                            }),
                            now_unix_millis: started_at_unix_millis,
                        },
                    )
                    .await;
                    entries.push(make_entry(run_key, table_kind, None, lapsed_tok, outcome));
                    continue;
                };
                let saga_payload = SagaRunnerPayload {
                    mode: SagaExecutionMode::ReconcileLapsed(Box::new(binding.reconcile_input)),
                };
                match run_saga(runner_deps, binding.runner_params, saga_payload).await {
                    Ok(saga_output) => {
                        entries.push(make_entry(
                            run_key,
                            table_kind,
                            None,
                            lapsed_tok,
                            CompleterRecordOutcome::SagaConverged(Box::new(saga_output)),
                        ));
                    }
                    Err(orch_err) => {
                        if orch_err
                            .downcast_trigger_ref::<SagaRunnerInternalError>()
                            .is_some_and(|e| {
                                e.kind == SagaInternalFailureKind::DrainDeadlineElapsed
                            })
                        {
                            drain_deadline_reached = true;
                            entries.push(make_entry(
                                run_key,
                                table_kind,
                                None,
                                lapsed_tok,
                                CompleterRecordOutcome::DeferredDrainDeadline,
                            ));
                            for remaining in iter {
                                append_deferred_drain_entry(&mut entries, remaining, table_kind);
                            }
                            break;
                        }
                        let store_refusal = orch_err
                            .downcast_trigger_ref::<IdempotencyStoreError>()
                            .and_then(IdempotencyStoreError::refusal_detail);
                        match store_refusal {
                            Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
                                entries.push(make_entry(
                                    run_key,
                                    table_kind,
                                    None,
                                    lapsed_tok,
                                    CompleterRecordOutcome::DeferredLiveLease,
                                ));
                            }
                            Some(IdempotencyStoreRefusalDetail::RecordNotFound(_)) => {
                                entries.push(make_entry(
                                    run_key,
                                    table_kind,
                                    None,
                                    lapsed_tok,
                                    CompleterRecordOutcome::SkippedAbsent,
                                ));
                            }
                            _ => {
                                let outcome = escalate_saga_summary(
                                    deps,
                                    params,
                                    SagaEscalationInput {
                                        summary: *summary,
                                        run_saga_ran: true,
                                        degraded_override: binding.degraded_dependency_override,
                                        recovery_override: binding.recovery_action_override,
                                        orch_err: Some(orch_err),
                                        fallback_internal: None,
                                        now_unix_millis: started_at_unix_millis,
                                    },
                                )
                                .await;
                                entries.push(make_entry(
                                    run_key, table_kind, None, lapsed_tok, outcome,
                                ));
                            }
                        }
                    }
                }
            }
            LapsedRecordEntry::StageLease(stage_summary) => {
                let key = stage_summary.stage_key;
                let tok = stage_summary.lapsed_fencing_token;
                let is_comp = key.scope_kind() == IdempotencyScopeKind::SagaCompensation;
                let req = EscalationDispatchRequest {
                    record_key: key,
                    fencing_token: tok,
                    input_fingerprint: stage_summary.input_fingerprint,
                    incident_kind: if is_comp {
                        OperatorEscalationIncidentKind::CompensationFailure
                    } else {
                        OperatorEscalationIncidentKind::UnresolvableLease
                    },
                    failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                    degraded_dependency: DegradedDependencyKind::DurableStore,
                    durable_job_state: if is_comp {
                        EscalatedDurableJobState::CompensationHalted
                    } else {
                        EscalatedDurableJobState::LapsedInFlightUnresolvable
                    },
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    observed_settlement_fact: None,
                    custodied_material: project_custodied_material(
                        &stage_summary.custodied_slot_summaries,
                    ),
                    compensation_steps: if is_comp {
                        vec![CompensationStepSummary {
                            step_key: key,
                            fencing_token: tok,
                            failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                            observed_settlement_fact: None,
                        }]
                    } else {
                        Vec::new()
                    },
                    unresolvable_cause: CompleterUnresolvableCause::OpaqueError(Box::new(
                        CompleterInternalError {
                            kind: CompleterInternalFailureKind::UnexpectedTableEntry,
                            target_kind,
                            family: None,
                            record_key: Some(key),
                        },
                    )),
                    saga_checkpoint: None,
                };
                let outcome =
                    dispatch_escalation_outcome(deps, params, req, started_at_unix_millis).await;
                entries.push(make_entry(key, table_kind, None, tok, outcome));
            }
        }
    }

    Ok(SweepOutcome {
        store_observed_at_unix_millis: Some(listed.observed_at_unix_millis),
        next_cursor: listed.next_cursor,
        drain_deadline_reached,
        entries,
    })
}

pub(super) async fn run_stage_leases_sweep(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    mut sweep: StageLeasesSweepInput,
    started_at_unix_millis: u64,
) -> Result<SweepOutcome, OrchestratorError> {
    let target_kind = CompleterPassTargetKind::StageLeasesBatch;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let listed = scan_lapsed_page(
        deps,
        params,
        table_kind,
        target_kind,
        sweep.resume_after_key,
        sweep.filter,
        started_at_unix_millis,
    )
    .await?;

    let mut entries = Vec::new();
    let mut drain_deadline_reached = false;
    let mut iter = listed.entries.into_iter();
    while let Some(entry) = iter.next() {
        let clock_disp = if entries.is_empty() {
            OrchestratorFailureDisposition::PreEffectFailure
        } else {
            OrchestratorFailureDisposition::AmbiguousInFlightFailure
        };
        if check_drain_deadline(deps, params, target_kind, clock_disp)? {
            drain_deadline_reached = true;
            append_deferred_drain_entry(&mut entries, entry, table_kind);
            for remaining in iter {
                append_deferred_drain_entry(&mut entries, remaining, table_kind);
            }
            break;
        }
        match entry {
            LapsedRecordEntry::StageLease(summary) => {
                let key = summary.stage_key;
                let tok = summary.lapsed_fencing_token;
                let custodied = project_custodied_material(&summary.custodied_slot_summaries);
                let Some(binding) = sweep.stage_bindings.remove(&key) else {
                    let is_comp = key.scope_kind() == IdempotencyScopeKind::SagaCompensation;
                    let req = EscalationDispatchRequest {
                        record_key: key,
                        fencing_token: tok,
                        input_fingerprint: summary.input_fingerprint,
                        incident_kind: if is_comp {
                            OperatorEscalationIncidentKind::CompensationFailure
                        } else {
                            OperatorEscalationIncidentKind::UnresolvableLease
                        },
                        failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        durable_job_state: if is_comp {
                            EscalatedDurableJobState::CompensationHalted
                        } else if key.scope_kind() == IdempotencyScopeKind::SagaFinalizer {
                            EscalatedDurableJobState::FinalizerBlocked
                        } else {
                            EscalatedDurableJobState::LapsedInFlightUnresolvable
                        },
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        observed_settlement_fact: None,
                        custodied_material: custodied,
                        compensation_steps: if is_comp {
                            vec![CompensationStepSummary {
                                step_key: key,
                                fencing_token: tok,
                                failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                                observed_settlement_fact: None,
                            }]
                        } else {
                            Vec::new()
                        },
                        unresolvable_cause: CompleterUnresolvableCause::OpaqueError(Box::new(
                            CompleterInternalError {
                                kind: CompleterInternalFailureKind::MissingStageBinding,
                                target_kind,
                                family: None,
                                record_key: Some(key),
                            },
                        )),
                        saga_checkpoint: None,
                    };
                    let outcome =
                        dispatch_escalation_outcome(deps, params, req, started_at_unix_millis)
                            .await;
                    entries.push(make_entry(key, table_kind, None, tok, outcome));
                    continue;
                };
                let family = binding.invocation.family();
                let ctx = StageDispatchContext {
                    target_kind,
                    record_key: key,
                    fencing_token: tok,
                    input_fingerprint: summary.input_fingerprint,
                    custodied_material: custodied,
                    degraded_dependency_override: binding.degraded_dependency_override,
                    recovery_action_override: binding.recovery_action_override,
                };
                let outcome = dispatch_stage_invocation(
                    deps,
                    params,
                    binding.invocation,
                    ctx,
                    started_at_unix_millis,
                )
                .await;
                entries.push(make_entry(key, table_kind, Some(family), tok, outcome));
            }
            LapsedRecordEntry::SagaRun(saga_summary) => {
                let key = saga_summary.progress_record.run_key();
                let tok = saga_summary.lapsed_fencing_token;
                let req = EscalationDispatchRequest {
                    record_key: key,
                    fencing_token: tok,
                    input_fingerprint: fallback_input_fingerprint(key),
                    incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                    failed_capability: EscalatedCapabilityKind::IdempotencyCustody,
                    degraded_dependency: DegradedDependencyKind::DurableStore,
                    durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    observed_settlement_fact: None,
                    custodied_material: CustodiedMaterialSummary {
                        custodied_secret_form: None,
                        custodied_single_use_form: None,
                        content_commitment: None,
                    },
                    compensation_steps: Vec::new(),
                    unresolvable_cause: CompleterUnresolvableCause::OpaqueError(Box::new(
                        CompleterInternalError {
                            kind: CompleterInternalFailureKind::UnexpectedTableEntry,
                            target_kind,
                            family: None,
                            record_key: Some(key),
                        },
                    )),
                    saga_checkpoint: None,
                };
                let outcome =
                    dispatch_escalation_outcome(deps, params, req, started_at_unix_millis).await;
                entries.push(make_entry(key, table_kind, None, tok, outcome));
            }
        }
    }

    Ok(SweepOutcome {
        store_observed_at_unix_millis: Some(listed.observed_at_unix_millis),
        next_cursor: listed.next_cursor,
        drain_deadline_reached,
        entries,
    })
}
