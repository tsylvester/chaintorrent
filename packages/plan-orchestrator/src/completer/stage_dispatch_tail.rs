//! Error classification helpers and `Lifecycle`..`Submission` reconciler dispatch for [`super::stage_dispatch`].

use cas_port::reconcile::CasReconcileError;
use claim_stage_port::reconcile::ClaimStageReconcileError;
use credential_store_port::reconcile::CredentialStoreReconcileError;
use custody_port::reconcile::CustodyReconcileError;
use delivery_stage_port::reconcile::DeliveryStageReconcileError;
use filesystem_port::reconcile::FilesystemReconcileError;
use firewall_port::reconcile::{FirewallEscalationDisposition, FirewallReconcileError};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use lifecycle_port::reconcile::{
    LifecycleReconcileError, LifecycleReconcileSuccessReturn, reconcile_lifecycle,
};
use operator_escalation_port::declaration::EscalatedDurableJobState;
use operator_escalation_port::reconcile::{
    EscalationRecordReconcileOutcome, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileSuccessReturn, reconcile_operator_escalation,
};
use payment_port::reconcile::{
    PaymentReconcileError, PaymentReconcileOutcome, reconcile_payment_lease,
};
use publish_stage_port::reconcile::{PublishStageReconcileOutcome, reconcile_publish_stage};
use redirect_port::reconcile::{RedirectReconcileError, reconcile_redirect};
use resolution_stage_port::reconcile::{
    ResolutionStageReconcileError, ResolutionStageReconcileOutcome, reconcile_resolution_stage,
};
use seed_host_port::reconcile::{
    SeedHostReconcileError, SeedHostReconcileFailureDisposition, reconcile_seed_host,
};
use submission_port::reconcile::{
    SubmissionReconcileError, SubmissionReconcileOutcome, reconcile_submission_lapsed_lease,
};

use super::escalation::fingerprint_from_key;
use super::interface::{
    CompleterDeps, CompleterInternalError, CompleterInternalFailureKind,
    CompleterIrreversibleFamilyIdentifier, CompleterUnresolvableCause, StageReconcileInvocation,
    StageReconcileOutput,
};
use super::stage_dispatch::{DispatchClassification, StageDispatchContext};

#[derive(Clone, Copy)]
pub(super) enum StoreErrorDisposition {
    DeferredLiveLease,
    SkippedAbsent,
    Escalate(EscalatedDurableJobState),
}

pub(super) fn classify_store_error(err: &IdempotencyStoreError) -> StoreErrorDisposition {
    match err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            StoreErrorDisposition::DeferredLiveLease
        }
        Some(IdempotencyStoreRefusalDetail::RecordNotFound(_)) => {
            StoreErrorDisposition::SkippedAbsent
        }
        Some(IdempotencyStoreRefusalDetail::SupersededFencingToken(_)) => {
            StoreErrorDisposition::Escalate(EscalatedDurableJobState::SupersededTokenObserved)
        }
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            StoreErrorDisposition::Escalate(EscalatedDurableJobState::CustodyFingerprintDiverged)
        }
        _ => StoreErrorDisposition::Escalate(EscalatedDurableJobState::LapsedInFlightUnresolvable),
    }
}

pub(super) fn from_store_disposition<E: std::error::Error + Send + Sync + 'static>(
    disp: StoreErrorDisposition,
    outer: E,
) -> DispatchClassification {
    match disp {
        StoreErrorDisposition::DeferredLiveLease => DispatchClassification::DeferredLiveLease,
        StoreErrorDisposition::SkippedAbsent => DispatchClassification::SkippedAbsent,
        StoreErrorDisposition::Escalate(hint) => DispatchClassification::EscalateSingle {
            hint,
            cause: CompleterUnresolvableCause::OpaqueError(Box::new(outer)),
        },
    }
}

pub(super) fn missing_deps_escalation(
    family: CompleterIrreversibleFamilyIdentifier,
    ctx: &StageDispatchContext,
) -> DispatchClassification {
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(CompleterInternalError {
            kind: CompleterInternalFailureKind::MissingStageReconcilerDeps,
            target_kind: ctx.target_kind,
            family: Some(family),
            record_key: Some(ctx.record_key),
        })),
    }
}

pub(super) fn classify_cas_error(err: CasReconcileError) -> DispatchClassification {
    if let CasReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_claim_stage_error(err: ClaimStageReconcileError) -> DispatchClassification {
    if let ClaimStageReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_credential_store_error(
    err: CredentialStoreReconcileError,
) -> DispatchClassification {
    if let CredentialStoreReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_custody_error(err: CustodyReconcileError) -> DispatchClassification {
    if matches!(err, CustodyReconcileError::CustodyLiveLeaseConflict(_)) {
        return DispatchClassification::DeferredLiveLease;
    }
    if let CustodyReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_delivery_stage_error(
    err: DeliveryStageReconcileError,
) -> DispatchClassification {
    if let DeliveryStageReconcileError::IdempotencyStore { ref source, .. } = err {
        let disp = classify_store_error(source);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_filesystem_error(err: FilesystemReconcileError) -> DispatchClassification {
    if let FilesystemReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) fn classify_firewall_error(err: FirewallReconcileError) -> DispatchClassification {
    if let FirewallReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    if let FirewallReconcileError::UnsettledPortFailure(ref unsettled) = err
        && unsettled.escalation_disposition == FirewallEscalationDisposition::RetryAfterLapse
    {
        return DispatchClassification::DeferredLiveLease;
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

fn classify_seed_host_error(err: SeedHostReconcileError) -> DispatchClassification {
    if let SeedHostReconcileError::IdempotencyStore(ref store_err) = err {
        let disp = classify_store_error(store_err);
        return from_store_disposition(disp, err);
    }
    if err.failure_disposition()
        == SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
        && !err.requires_operator_escalation()
    {
        return DispatchClassification::DeferredLiveLease;
    }
    DispatchClassification::EscalateSingle {
        hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
        cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
    }
}

pub(super) async fn run_tail_family_reconciler(
    deps: &CompleterDeps<'_>,
    invocation: StageReconcileInvocation,
    ctx: &StageDispatchContext,
) -> DispatchClassification {
    let family = invocation.family();
    match invocation {
        StageReconcileInvocation::Lifecycle { params, payload } => {
            let Some(lc_deps) = deps.stage_reconcilers.lifecycle else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_lifecycle(lc_deps, *params, *payload).await {
                Ok(out) => match &out {
                    LifecycleReconcileSuccessReturn::EscalationRequired(_) => {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::StageOutcome(Box::new(
                                StageReconcileOutput::Lifecycle(Box::new(out)),
                            )),
                        }
                    }
                    LifecycleReconcileSuccessReturn::AlreadySettled(_)
                    | LifecycleReconcileSuccessReturn::SettledFromHost(_)
                    | LifecycleReconcileSuccessReturn::ObservedConflict(_)
                    | LifecycleReconcileSuccessReturn::Resumed(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::Lifecycle(Box::new(
                            out,
                        )))
                    }
                },
                Err(err) => {
                    if let LifecycleReconcileError::IdempotencyStore(ref store_err) = err {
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
        StageReconcileInvocation::OperatorEscalation { params, payload } => {
            let Some(oe_deps) = deps.stage_reconcilers.operator_escalation else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_operator_escalation(oe_deps, *params, *payload).await {
                Ok(out) => match &out {
                    OperatorEscalationReconcileSuccessReturn::SingleKey(rec)
                        if matches!(
                            rec.as_ref(),
                            EscalationRecordReconcileOutcome::RetryPending(_)
                        ) =>
                    {
                        DispatchClassification::DeferredLiveLease
                    }
                    OperatorEscalationReconcileSuccessReturn::SingleKey(_)
                    | OperatorEscalationReconcileSuccessReturn::LapsedBatch(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::OperatorEscalation(
                            Box::new(out),
                        ))
                    }
                },
                Err(err) => {
                    if let OperatorEscalationReconcileErrorReturn::IdempotencyStore(ref store_err) =
                        err
                    {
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
        StageReconcileInvocation::Payment { params, payload } => {
            let Some(pay_deps) = deps.stage_reconcilers.payment else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_payment_lease(pay_deps, *params, *payload).await {
                Ok(out) => match &out {
                    PaymentReconcileOutcome::EscalationRequired(_) => {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::StageOutcome(Box::new(
                                StageReconcileOutput::Payment(Box::new(out)),
                            )),
                        }
                    }
                    PaymentReconcileOutcome::AlreadySettledReplay(_)
                    | PaymentReconcileOutcome::ReconciledOutput(_)
                    | PaymentReconcileOutcome::SettledObservedFailure(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::Payment(Box::new(
                            out,
                        )))
                    }
                },
                Err(err) => {
                    if let PaymentReconcileError::IdempotencyStore(ref store_err) = err {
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
        StageReconcileInvocation::PublishStage { params, payload } => {
            let Some(pub_deps) = deps.stage_reconcilers.publish_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_publish_stage(pub_deps, *params, *payload).await {
                Ok(out) => match &out {
                    PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
                        DispatchClassification::EscalateSingle {
                            hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                            cause: CompleterUnresolvableCause::StageOutcome(Box::new(
                                StageReconcileOutput::PublishStage(Box::new(out)),
                            )),
                        }
                    }
                    PublishStageReconcileOutcome::AlreadySettledReplay(_)
                    | PublishStageReconcileOutcome::ObservedOutputSettled(_)
                    | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
                    | PublishStageReconcileOutcome::ReexecutedAndSettled(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::PublishStage(
                            Box::new(out),
                        ))
                    }
                },
                Err(err) => DispatchClassification::EscalateSingle {
                    hint: EscalatedDurableJobState::LapsedInFlightUnresolvable,
                    cause: CompleterUnresolvableCause::OpaqueError(Box::new(err)),
                },
            }
        }
        StageReconcileInvocation::Redirect { params, payload } => {
            let Some(red_deps) = deps.stage_reconcilers.redirect else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_redirect(red_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::Redirect(Box::new(out)))
                }
                Err(err) => {
                    if let RedirectReconcileError::IdempotencyStore(ref store_err) = err {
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
        StageReconcileInvocation::ResolutionStage { params, payload } => {
            let Some(res_deps) = deps.stage_reconcilers.resolution_stage else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_resolution_stage(res_deps, *params, *payload).await {
                Ok(report) => {
                    let mut items = Vec::new();
                    for entry in &report.entries {
                        if let ResolutionStageReconcileOutcome::UnresolvableForEscalation(unres) =
                            &entry.outcome
                        {
                            let key = entry.stage_key.into_stage_idempotency_key();
                            let tok = unres
                                .reclaimed_fencing_token
                                .or(unres.previous_lapsed_token)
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
                    if items.is_empty() && report.entries.len() == 1 {
                        match &report.entries[0].outcome {
                            ResolutionStageReconcileOutcome::DeferredLiveLeaseConflict(_)
                            | ResolutionStageReconcileOutcome::DeferredForRetry(_) => {
                                return DispatchClassification::DeferredLiveLease;
                            }
                            ResolutionStageReconcileOutcome::SettledOutput(_)
                            | ResolutionStageReconcileOutcome::SettledObservedFailure(_)
                            | ResolutionStageReconcileOutcome::AlreadySettledOutput(_)
                            | ResolutionStageReconcileOutcome::AlreadySettledObservedFailure(_)
                            | ResolutionStageReconcileOutcome::UnresolvableForEscalation(_) => {}
                        }
                    }
                    let out = StageReconcileOutput::ResolutionStage(Box::new(report));
                    if items.is_empty() {
                        DispatchClassification::Settled(out)
                    } else {
                        DispatchClassification::EscalateBatch { output: out, items }
                    }
                }
                Err(err) => {
                    if let ResolutionStageReconcileError::IdempotencyStore(ref store_err) = err {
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
        StageReconcileInvocation::SeedHost { params, payload } => {
            let Some(sh_deps) = deps.stage_reconcilers.seed_host else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_seed_host(sh_deps, *params, *payload).await {
                Ok(out) => {
                    DispatchClassification::Settled(StageReconcileOutput::SeedHost(Box::new(out)))
                }
                Err(err) => classify_seed_host_error(err),
            }
        }
        StageReconcileInvocation::Submission { params, payload } => {
            let Some(sub_deps) = deps.stage_reconcilers.submission else {
                return missing_deps_escalation(family, ctx);
            };
            match reconcile_submission_lapsed_lease(sub_deps, *params, *payload).await {
                Ok(out) => match &out {
                    SubmissionReconcileOutcome::StillPendingOnChain(_) => {
                        DispatchClassification::DeferredLiveLease
                    }
                    SubmissionReconcileOutcome::AlreadySettledReceipt(_)
                    | SubmissionReconcileOutcome::AlreadySettledObservedRefusal(_)
                    | SubmissionReconcileOutcome::SettledFromQueryReceipt(_)
                    | SubmissionReconcileOutcome::SettledAfterRerun(_)
                    | SubmissionReconcileOutcome::SettledObservedRefusal(_) => {
                        DispatchClassification::Settled(StageReconcileOutput::Submission(Box::new(
                            out,
                        )))
                    }
                },
                Err(err) => {
                    if let SubmissionReconcileError::IdempotencyStore(ref store_err) = err {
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
        StageReconcileInvocation::Cas { .. }
        | StageReconcileInvocation::ClaimStage { .. }
        | StageReconcileInvocation::CredentialStore { .. }
        | StageReconcileInvocation::Custody { .. }
        | StageReconcileInvocation::DeliveryStage { .. }
        | StageReconcileInvocation::Filesystem { .. }
        | StageReconcileInvocation::Firewall { .. }
        | StageReconcileInvocation::FirstFinderStage { .. }
        | StageReconcileInvocation::IdentityStage { .. }
        | StageReconcileInvocation::InstallStage { .. } => missing_deps_escalation(family, ctx),
    }
}
