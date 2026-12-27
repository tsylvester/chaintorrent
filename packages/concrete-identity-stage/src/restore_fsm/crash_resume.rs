//! Asynchronous `SI-15` / `XA-03` crash-resume reconciliation entrypoint delegating interrupted `RecoverRootFromHolderSeed` leases to `custody-port/reconcile` for [`super`].

use custody_port::declaration::{CustodyOperationKind, DeviceRole};
use custody_port::reconcile::{
    CustodyReconcileError, CustodyReconcileSuccessReturn, CustodyUnresolvableCause,
    reconcile_custody,
};

use crate::backup_policy::{
    BackupLifecycleEvent, BackupProfileMode, BackupStatus, transition_backup_status,
};
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};

use super::gates::advance_restore_fsm_state;
use super::identifiers::RestoreCrashResumeOutcome;
use super::interface::{
    RestoreCrashResumeDeps, RestoreCrashResumeFuture, RestoreCrashResumeOutput,
    RestoreCrashResumeParams, RestoreCrashResumePayload, RestoreCrashResumeReturn,
};

fn map_custody_reconcile_error(err: CustodyReconcileError) -> IdentityLifecycleError {
    match err {
        CustodyReconcileError::CustodyLiveLeaseConflict(custody_err) => {
            IdentityLifecycleError::Custody(Box::new(custody_err))
        }
        CustodyReconcileError::DefinitiveNoEffectSettled(definitive) => {
            let parts = definitive.into_parts();
            drop(parts.released_single_use_inputs);
            IdentityLifecycleError::Custody(Box::new(parts.custody_error))
        }
        CustodyReconcileError::SettledPostEffectObserved(settled) => {
            IdentityLifecycleError::Custody(Box::new(settled.custody_error))
        }
        CustodyReconcileError::UnresolvableInFlight(unresolvable) => match unresolvable.cause {
            CustodyUnresolvableCause::PortAmbiguous(custody_err) => {
                IdentityLifecycleError::Custody(Box::new(custody_err))
            }
            CustodyUnresolvableCause::OutputConformance(_) => {
                IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
            }
        },
        CustodyReconcileError::IdempotencyStore(store_err) => {
            IdentityLifecycleError::IdempotencyStore(store_err)
        }
        CustodyReconcileError::SettlementStoreAfterCustodyFailure(compound) => {
            IdentityLifecycleError::IdempotencyStore(Box::new(compound.store_error))
        }
        CustodyReconcileError::ZeroStartTimestamp
        | CustodyReconcileError::UnselectedCustodyMember { .. }
        | CustodyReconcileError::ReadOnlyOperationUnsupported { .. }
        | CustodyReconcileError::ExecutionKeyScopeMismatch { .. }
        | CustodyReconcileError::VerificationExpectationOperationMismatch { .. }
        | CustodyReconcileError::CustodyAcceptance(_)
        | CustodyReconcileError::IneligibleCustodiedSlot { .. }
        | CustodyReconcileError::IncompatibleExpectedOutcomeForm { .. }
        | CustodyReconcileError::UnsupportedOutcomeRecordVersion { .. }
        | CustodyReconcileError::UnexpectedStoreOutputVariant { .. }
        | CustodyReconcileError::DeduplicationIdentityMismatch { .. }
        | CustodyReconcileError::IdempotencyPrimitive(_)
        | CustodyReconcileError::IdempotencyDeclaration(_) => {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::ActiveSignerAudit,
            })
        }
    }
}

async fn execute_resume_interrupted_root_restore(
    deps: RestoreCrashResumeDeps<'_>,
    params: RestoreCrashResumeParams,
    payload: RestoreCrashResumePayload,
) -> RestoreCrashResumeReturn {
    match params.profile_mode {
        BackupProfileMode::CacheOnly => {
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::CacheOnlyModeForbidden,
            ));
        }
        BackupProfileMode::FullNetworked => {}
    }

    match params.device_role {
        DeviceRole::Reader => {
            return Err(IdentityLifecycleError::RestoreFsm(
                RestoreFsmRefusal::ReaderRoleForbidden,
            ));
        }
        DeviceRole::Root => {}
    }

    if params.reconcile_params.custody_plan_params.operation_kind()
        != CustodyOperationKind::RecoverRootFromHolderSeed
    {
        return Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::ActiveSignerAudit,
            },
        ));
    }

    let reconcile_outcome = reconcile_custody(
        deps.custody_reconcile,
        params.reconcile_params,
        payload.reconcile_payload,
    )
    .await
    .map_err(map_custody_reconcile_error)?;

    let outcome = match reconcile_outcome {
        CustodyReconcileSuccessReturn::AlreadySettledReplay(replay) => {
            RestoreCrashResumeOutcome::AlreadySettledReplay(replay)
        }
        CustodyReconcileSuccessReturn::ReconciledCommit(commit) => {
            RestoreCrashResumeOutcome::ReconciledCommit(commit)
        }
    };

    let final_state = advance_restore_fsm_state(
        RestoreFsmState::CrashResumeAndRoleGate,
        RestoreFsmState::ActiveSignerAudit,
    )
    .map_err(IdentityLifecycleError::RestoreFsm)?;

    let resulting_backup_status = transition_backup_status(
        BackupStatus::Unbacked,
        BackupLifecycleEvent::RestoreCompleted {
            recovery_mode: params.expected_recovery_mode,
        },
    );

    Ok(RestoreCrashResumeOutput {
        outcome,
        resulting_backup_status,
        final_state,
    })
}

/// Resumes an interrupted `RecoverRootFromHolderSeed` custody lease via `reconcile_custody`, preserving inner `CustodyError` and `IdempotencyStoreError` fidelity (`SI-15`, `XA-03`, `IW-05`).
pub fn resume_interrupted_root_restore<'a>(
    deps: RestoreCrashResumeDeps<'a>,
    params: RestoreCrashResumeParams,
    payload: RestoreCrashResumePayload,
) -> RestoreCrashResumeFuture<'a> {
    Box::pin(execute_resume_interrupted_root_restore(
        deps, params, payload,
    ))
}
