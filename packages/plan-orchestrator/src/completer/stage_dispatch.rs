//! Exhaustive `18`-family irreversible stage-reconciler dispatch (`Cas`..`InstallStage` + delegation to [`super::stage_dispatch_tail`]) and escalation routing for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
};
use cas_port::reconcile::reconcile_cas;
use claim_stage_port::reconcile::reconcile_claim_stage;
use credential_store_port::reconcile::reconcile_credential_store;
use custody_port::reconcile::reconcile_custody;
use delivery_stage_port::reconcile::{DeliveryStageReconcileOutcome, reconcile_delivery_stage};
use filesystem_port::reconcile::reconcile_filesystem_stage;
use firewall_port::reconcile::reconcile_firewall;
use first_finder_stage_port::reconcile::{
    FirstFinderReconcileRecordOutcome, reconcile_first_finder_stage,
};
use identity_stage_port::reconcile::{
    IdentityStageReconcileEntryOutcome, IdentityStageReconcileError,
    reconcile_lapsed_identity_stage_leases,
};
use install_stage_port::reconcile::{
    InstallStageReconcileEntryOutcome, InstallStageReconcileError, reconcile_install_stage,
};
use operator_escalation_port::declaration::{
    CompensationStepSummary, CustodiedMaterialSummary, DegradedDependencyKind,
    EscalatedDurableJobState, OperatorEscalationIncidentKind, OperatorRecoveryAction,
};

use super::escalation::{
    EscalationDispatchRequest, dispatch_batch_escalation, dispatch_escalation_outcome,
    fingerprint_from_key,
};
use super::interface::{
    CompleterDeps, CompleterInternalError, CompleterInternalFailureKind,
    CompleterIrreversibleFamilyIdentifier, CompleterParams, CompleterPassTargetKind,
    CompleterRecordOutcome, CompleterUnresolvableCause, StageBatchEscalationRecord,
    StageReconcileInvocation, StageReconcileOutput,
};
use super::stage_dispatch_tail::{
    classify_cas_error, classify_claim_stage_error, classify_credential_store_error,
    classify_custody_error, classify_delivery_stage_error, classify_filesystem_error,
    classify_firewall_error, classify_store_error, from_store_disposition, missing_deps_escalation,
    run_tail_family_reconciler,
};

pub(super) struct StageDispatchContext {
    pub(super) target_kind: CompleterPassTargetKind,
    pub(super) record_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) custodied_material: CustodiedMaterialSummary,
    pub(super) degraded_dependency_override: Option<DegradedDependencyKind>,
    pub(super) recovery_action_override: Option<OperatorRecoveryAction>,
}

pub(super) enum DispatchClassification {
    Settled(StageReconcileOutput),
    DeferredLiveLease,
    SkippedAbsent,
    EscalateSingle {
        hint: EscalatedDurableJobState,
        cause: CompleterUnresolvableCause,
    },
    EscalateBatch {
        output: StageReconcileOutput,
        items: Vec<(
            StageIdempotencyKey,
            FencingToken,
            InputFingerprint,
            EscalatedDurableJobState,
        )>,
    },
}

fn classify_incident_and_job_state(
    record_key: StageIdempotencyKey,
    family: CompleterIrreversibleFamilyIdentifier,
    fencing_token: FencingToken,
    hint: EscalatedDurableJobState,
) -> (
    OperatorEscalationIncidentKind,
    EscalatedDurableJobState,
    Vec<CompensationStepSummary>,
) {
    match record_key.scope_kind() {
        IdempotencyScopeKind::SagaCompensation => (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalatedDurableJobState::CompensationHalted,
            vec![CompensationStepSummary {
                step_key: record_key,
                fencing_token,
                failed_capability: family.escalated_capability(),
                observed_settlement_fact: None,
            }],
        ),
        IdempotencyScopeKind::SagaFinalizer => (
            OperatorEscalationIncidentKind::UnresolvableLease,
            match hint {
                EscalatedDurableJobState::SupersededTokenObserved
                | EscalatedDurableJobState::CustodyFingerprintDiverged => hint,
                EscalatedDurableJobState::LapsedInFlightUnresolvable
                | EscalatedDurableJobState::CompensationHalted
                | EscalatedDurableJobState::FinalizerBlocked => {
                    EscalatedDurableJobState::FinalizerBlocked
                }
            },
            Vec::new(),
        ),
        IdempotencyScopeKind::SagaRun
        | IdempotencyScopeKind::StageExecution
        | IdempotencyScopeKind::InnerFamilyCall => (
            OperatorEscalationIncidentKind::UnresolvableLease,
            match hint {
                EscalatedDurableJobState::CompensationHalted => {
                    EscalatedDurableJobState::LapsedInFlightUnresolvable
                }
                other @ EscalatedDurableJobState::LapsedInFlightUnresolvable
                | other @ EscalatedDurableJobState::SupersededTokenObserved
                | other @ EscalatedDurableJobState::CustodyFingerprintDiverged
                | other @ EscalatedDurableJobState::FinalizerBlocked => other,
            },
            Vec::new(),
        ),
    }
}

fn build_stage_escalation_req(
    ctx: &StageDispatchContext,
    family: CompleterIrreversibleFamilyIdentifier,
    key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    hint: EscalatedDurableJobState,
    cause: CompleterUnresolvableCause,
) -> EscalationDispatchRequest {
    let (incident_kind, durable_job_state, compensation_steps) =
        classify_incident_and_job_state(key, family, fencing_token, hint);
    EscalationDispatchRequest {
        record_key: key,
        fencing_token,
        input_fingerprint,
        incident_kind,
        failed_capability: family.escalated_capability(),
        degraded_dependency: ctx
            .degraded_dependency_override
            .unwrap_or_else(|| family.default_degraded_dependency()),
        durable_job_state,
        recovery_action: ctx
            .recovery_action_override
            .unwrap_or_else(|| family.default_recovery_action()),
        observed_settlement_fact: None,
        custodied_material: ctx.custodied_material,
        compensation_steps,
        unresolvable_cause: cause,
        saga_checkpoint: None,
    }
}

async fn run_family_reconciler(
    deps: &CompleterDeps<'_>,
    invocation: StageReconcileInvocation,
    ctx: &StageDispatchContext,
) -> DispatchClassification {
    let family = invocation.family();
    match invocation {
        StageReconcileInvocation::Cas { params, payload } => {
            let Some(cas_deps) = deps.stage_reconcilers.cas else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_cas(cas_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::Cas(Box::new(out)))
                }
                Err(err) => classify_cas_error(err),
            }
        }
        StageReconcileInvocation::ClaimStage { params, payload } => {
            let Some(claim_deps) = deps.stage_reconcilers.claim_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_claim_stage(claim_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::ClaimStage(Box::new(out)))
                }
                Err(err) => classify_claim_stage_error(err),
            }
        }
        StageReconcileInvocation::CredentialStore { params, payload } => {
            let Some(cred_deps) = deps.stage_reconcilers.credential_store else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_credential_store(cred_deps, *params, *payload).await {
                Ok(out) => DispatchClassification::Settled(StageReconcileOutput::CredentialStore(
                    Box::new(out),
                )),
                Err(err) => classify_credential_store_error(err),
            }
        }
        StageReconcileInvocation::Custody { params, payload } => {
            let Some(cust_deps) = deps.stage_reconcilers.custody else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_custody(cust_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::Custody(Box::new(out)))
                }
                Err(err) => classify_custody_error(err),
            }
        }
        StageReconcileInvocation::DeliveryStage { params, payload } => {
            let Some(del_deps) = deps.stage_reconcilers.delivery_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_delivery_stage(del_deps, *params, *payload).await {
                Ok(out) => match &out {
                    DeliveryStageReconcileOutcome::LiveLeaseHeld(_)
                    | DeliveryStageReconcileOutcome::StillPending(_) => {
                        DispatchClassification::DeferredLiveLease
                    }
                    DeliveryStageReconcileOutcome::RecordAbsentInStore(_) => {
                        DispatchClassification::SkippedAbsent
                    }
                    DeliveryStageReconcileOutcome::EscalationRequired(_) => {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::StageOutcome(Box::new(
                                StageReconcileOutput::DeliveryStage(Box::new(out)),
                            )),
                        }
                    }
                    DeliveryStageReconcileOutcome::AlreadySettledOutputs(_)
                    | DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(_)
                    | DeliveryStageReconcileOutcome::SettledFromExternalObservation(_)
                    | DeliveryStageReconcileOutcome::SettledAfterRerun(_)
                    | DeliveryStageReconcileOutcome::SettledObservedRefusal(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::DeliveryStage(
                            Box::new(out),
                        ))
                    }
                },
                Err(err) => classify_delivery_stage_error(err),
            }
        }
        StageReconcileInvocation::Filesystem { params, payload } => {
            let Some(fs_deps) = deps.stage_reconcilers.filesystem else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_filesystem_stage(fs_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::Filesystem(Box::new(out)))
                }
                Err(err) => classify_filesystem_error(err),
            }
        }
        StageReconcileInvocation::Firewall { params, payload } => {
            let Some(fw_deps) = deps.stage_reconcilers.firewall else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_firewall(fw_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::Firewall(Box::new(out)))
                }
                Err(err) => classify_firewall_error(err),
            }
        }
        StageReconcileInvocation::FirstFinderStage { params, payload } => {
            let Some(ff_deps) = deps.stage_reconcilers.first_finder_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_first_finder_stage(ff_deps, *params, *payload).await {
                Ok(report) => {
                    let mut items = Vec::new();
                    for rec in &report.records {
                        if let FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(unres) =
                            rec
                        {
                            let key = unres.summary.stage_key;
                            let tok = unres
                                .summary
                                .reclaimed_fencing_token
                                .or(unres.summary.previous_lapsed_token)
                                .unwrap_or(ctx.fencing_token);
                            let fp = fingerprint_from_key(key).unwrap_or(ctx.input_fingerprint);
                            items.push((
                                key,
                                tok,
                                fp,
                                EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            ));
                        }
                    }
                    let out = StageReconcileOutput::FirstFinderStage(Box::new(report));
                    if items.is_empty() {
                        DispatchClassification::Settled(out)
                    } else {
                        DispatchClassification::EscalateBatch { output: out, items }
                    }
                }
                Err(err) => DispatchClassification::EscalateSingle {
                    hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                    cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
                },
            }
        }
        StageReconcileInvocation::IdentityStage { params, payload } => {
            let Some(id_deps) = deps.stage_reconcilers.identity_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_lapsed_identity_stage_leases(id_deps, *params, *payload).await {
                Ok(report) => {
                    let mut items = Vec::new();
                    for entry in &report.entries {
                        if let IdentityStageReconcileEntryOutcome::EscalationRequired(cand) =
                            &entry.outcome
                        {
                            let key = cand.stage_key;
                            let tok = cand.lapsed_fencing_token;
                            let fp = fingerprint_from_key(key).unwrap_or(ctx.input_fingerprint);
                            items.push((
                                key,
                                tok,
                                fp,
                                EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            ));
                        }
                    }
                    let out = StageReconcileOutput::IdentityStage(Box::new(report));
                    if items.is_empty() {
                        DispatchClassification::Settled(out)
                    } else {
                        DispatchClassification::EscalateBatch { output: out, items }
                    }
                }
                Err(err) => {
                    if let IdentityStageReconcileError::StoreListFailed(ref store_err) = err {
                        let disp = classify_store_error(store_err);
                        from_store_disposition(disp, err)
                    } else {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
                        }
                    }
                }
            }
        }
        StageReconcileInvocation::InstallStage { params, payload } => {
            let Some(inst_deps) = deps.stage_reconcilers.install_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_install_stage(inst_deps, *params, *payload).await {
                Ok(outcome) => {
                    let mut items = Vec::new();
                    for entry in &outcome.entries {
                        if let InstallStageReconcileEntryOutcome::EscalationNeeded(esc) = entry {
                            let key = esc.stage_key;
                            let tok = esc.reclaimed_fencing_token.unwrap_or(ctx.fencing_token);
                            let fp = fingerprint_from_key(key).unwrap_or(ctx.input_fingerprint);
                            items.push((
                                key,
                                tok,
                                fp,
                                EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            ));
                        }
                    }
                    if items.is_empty() && outcome.entries.len() == 1 {
                        match &outcome.entries[0] {
                            InstallStageReconcileEntryOutcome::LiveLeaseSkipped(_)
                            | InstallStageReconcileEntryOutcome::RetryableFailure(_) => {
                                return DispatchClassification::DeferredLiveLease;
                            }
                            InstallStageReconcileEntryOutcome::RecordAbsent(_) => {
                                return DispatchClassification::SkippedAbsent;
                            }
                            InstallStageReconcileEntryOutcome::AlreadySettledOutput(_)
                            | InstallStageReconcileEntryOutcome::AlreadySettledFailure(_)
                            | InstallStageReconcileEntryOutcome::ReconciledOutput(_)
                            | InstallStageReconcileEntryOutcome::ReconciledFailure(_)
                            | InstallStageReconcileEntryOutcome::FencingSuperseded(_)
                            | InstallStageReconcileEntryOutcome::EscalationNeeded(_) => {}
                        }
                    }
                    let out = StageReconcileOutput::InstallStage(Box::new(outcome));
                    if items.is_empty() {
                        DispatchClassification::Settled(out)
                    } else {
                        DispatchClassification::EscalateBatch { output: out, items }
                    }
                }
                Err(err) => {
                    if let InstallStageReconcileError::LapsedBatchScanFailed { ref source } = err {
                        let disp = classify_store_error(source);
                        from_store_disposition(disp, err)
                    } else {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
                        }
                    }
                }
            }
        }
        other @ StageReconcileInvocation::Lifecycle { .. }
        | other @ StageReconcileInvocation::OperatorEscalation { .. }
        | other @ StageReconcileInvocation::Payment { .. }
        | other @ StageReconcileInvocation::PublishStage { .. }
        | other @ StageReconcileInvocation::Redirect { .. }
        | other @ StageReconcileInvocation::ResolutionStage { .. }
        | other @ StageReconcileInvocation::SeedHost { .. }
        | other @ StageReconcileInvocation::Submission { .. } => {
            run_tail_family_reconciler(deps, other, ctx).await
        }
    }
}

pub(super) async fn dispatch_stage_invocation(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    invocation: StageReconcileInvocation,
    ctx: StageDispatchContext,
    now_unix_millis: u64,
) -> CompleterRecordOutcome {
    let family = invocation.family();
    match run_family_reconciler(deps, invocation, &ctx).await {
        DispatchClassification::Settled(output) => {
            CompleterRecordOutcome::StageReconciled(Box::new(output))
        }
        DispatchClassification::DeferredLiveLease => CompleterRecordOutcome::DeferredLiveLease,
        DispatchClassification::SkippedAbsent => CompleterRecordOutcome::SkippedAbsent,
        DispatchClassification::EscalateSingle { hint, cause } => {
            let req = build_stage_escalation_req(
                &ctx,
                family,
                ctx.record_key,
                ctx.fencing_token,
                ctx.input_fingerprint,
                hint,
                cause,
            );
            dispatch_escalation_outcome(deps, params, req, now_unix_millis).await
        }
        DispatchClassification::EscalateBatch { output, items } => {
            let mut escalations = Vec::with_capacity(items.len());
            for (item_key, item_tok, item_fp, item_hint) in items {
                let cause =
                    CompleterUnresolvableCause::OpaqueError(Box::new(CompleterInternalError {
                        kind: CompleterInternalFailureKind::UnexpectedTableEntry,
                        target_kind: ctx.target_kind,
                        family: Some(family),
                        record_key: Some(item_key),
                    }));
                let req = build_stage_escalation_req(
                    &ctx, family, item_key, item_tok, item_fp, item_hint, cause,
                );
                escalations
                    .push(dispatch_batch_escalation(deps, params, req, now_unix_millis).await);
            }
            CompleterRecordOutcome::StageBatchWithEscalations(Box::new(
                StageBatchEscalationRecord {
                    stage_output: output,
                    escalations,
                },
            ))
        }
    }
}
