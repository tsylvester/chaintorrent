//! Optional inner lapsed-lease reconciler dispatch (`reconcile_submission_lapsed_lease`, `reconcile_custody`, `reconcile_seed_host`, `reconcile_cas`) and exact error extraction for [`super::resume`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use cas_port::reconcile::{CasReconcileError, CasReconcileUnresolvedCause, reconcile_cas};
use custody_port::reconcile::{CustodyReconcileError, CustodyUnresolvableCause, reconcile_custody};
use resolution_stage_port::declaration::{
    ResolutionStageExecutionContext, ResolutionStageOperationKind,
};
use seed_host_port::reconcile::{SeedHostReconcileError, reconcile_seed_host};
use submission_port::reconcile::{SubmissionReconcileError, reconcile_submission_lapsed_lease};

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{HedgedResolutionRemoteDeps, HedgedResolutionRemoteRuntimeConfig};

fn map_submission_reconcile_err(
    err: SubmissionReconcileError,
    execution_context: &ResolutionStageExecutionContext,
    active_fencing_token: FencingToken,
) -> HedgedResolutionError {
    match err {
        SubmissionReconcileError::Submission(sub_err) => HedgedResolutionError::Submission(sub_err),
        SubmissionReconcileError::IdempotencyStore(store_err) => {
            HedgedResolutionError::IdempotencyStore(store_err)
        }
        SubmissionReconcileError::Declaration(_)
        | SubmissionReconcileError::Composition(_)
        | SubmissionReconcileError::IdempotencyPrimitive(_)
        | SubmissionReconcileError::IdempotencyStoreDeclaration(_)
        | SubmissionReconcileError::IntentAndVoucherForms(_)
        | SubmissionReconcileError::UnknownIdentifierName { .. }
        | SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. }
        | SubmissionReconcileError::ZeroCallStartTimestamp
        | SubmissionReconcileError::UnselectedSubmissionMember { .. }
        | SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. }
        | SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. }
        | SubmissionReconcileError::DeduplicationChainMismatch { .. }
        | SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. }
        | SubmissionReconcileError::MissingRerunSponsorSlot { .. }
        | SubmissionReconcileError::SponsorSlotFormMismatch { .. }
        | SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. }
        | SubmissionReconcileError::QuotaActionDisallowed { .. }
        | SubmissionReconcileError::StoreOutputOperationMismatch { .. }
        | SubmissionReconcileError::RecordedDeduplicationMismatch
        | SubmissionReconcileError::CustodySlotContractInvalid { .. }
        | SubmissionReconcileError::CustodySignedIntentFormMismatch { .. }
        | SubmissionReconcileError::CustodyDeduplicationMismatch
        | SubmissionReconcileError::UnexpectedReleasedCustody { .. }
        | SubmissionReconcileError::PortResponseIdentityMismatch { .. }
        | SubmissionReconcileError::PortResponseDeduplicationMismatch
        | SubmissionReconcileError::PortReceiptFormDisallowed { .. }
        | SubmissionReconcileError::PortReceiptFundingMismatch { .. }
        | SubmissionReconcileError::PortReceiptTierBelowMinimum { .. }
        | SubmissionReconcileError::PortTimestampPrecedesKeyIssue { .. }
        | SubmissionReconcileError::RerunReturnedAbsent => HedgedResolutionError::ProtocolRefusal(
            Box::new(HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                idempotency_key: execution_context.idempotency_key(),
                active_fencing_token: Some(active_fencing_token),
            }),
        ),
    }
}

fn map_custody_reconcile_err(
    err: CustodyReconcileError,
    execution_context: &ResolutionStageExecutionContext,
    active_fencing_token: FencingToken,
) -> HedgedResolutionError {
    match err {
        CustodyReconcileError::CustodyLiveLeaseConflict(cust_err) => {
            HedgedResolutionError::Custody(Box::new(cust_err))
        }
        CustodyReconcileError::DefinitiveNoEffectSettled(definitive) => {
            HedgedResolutionError::Custody(Box::new(definitive.into_parts().custody_error))
        }
        CustodyReconcileError::SettledPostEffectObserved(settled) => {
            HedgedResolutionError::Custody(Box::new(settled.custody_error))
        }
        CustodyReconcileError::UnresolvableInFlight(unresolvable) => match unresolvable.cause {
            CustodyUnresolvableCause::PortAmbiguous(cust_err) => {
                HedgedResolutionError::Custody(Box::new(cust_err))
            }
            CustodyUnresolvableCause::OutputConformance(_) => {
                HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                        idempotency_key: execution_context.idempotency_key(),
                        active_fencing_token: Some(active_fencing_token),
                    },
                ))
            }
        },
        CustodyReconcileError::IdempotencyStore(store_err) => {
            HedgedResolutionError::IdempotencyStore(store_err)
        }
        CustodyReconcileError::SettlementStoreAfterCustodyFailure(failure) => {
            HedgedResolutionError::IdempotencyStore(Box::new(failure.store_error))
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
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                    idempotency_key: execution_context.idempotency_key(),
                    active_fencing_token: Some(active_fencing_token),
                },
            ))
        }
    }
}

fn map_seed_host_reconcile_err(
    err: SeedHostReconcileError,
    execution_context: &ResolutionStageExecutionContext,
    active_fencing_token: FencingToken,
) -> HedgedResolutionError {
    match err {
        SeedHostReconcileError::SeedHostPort { source, .. } => {
            HedgedResolutionError::SeedHost(source)
        }
        SeedHostReconcileError::IdempotencyStore(store_err) => {
            HedgedResolutionError::IdempotencyStore(store_err)
        }
        SeedHostReconcileError::UnselectedMember { .. }
        | SeedHostReconcileError::Validation(_)
        | SeedHostReconcileError::Acceptance(_)
        | SeedHostReconcileError::StoreRecordIntegrity(_)
        | SeedHostReconcileError::EmittedOutputViolation(_) => {
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                    idempotency_key: execution_context.idempotency_key(),
                    active_fencing_token: Some(active_fencing_token),
                },
            ))
        }
    }
}

fn map_cas_reconcile_err(
    err: CasReconcileError,
    execution_context: &ResolutionStageExecutionContext,
    active_fencing_token: FencingToken,
) -> HedgedResolutionError {
    match err {
        CasReconcileError::SettledCasFailure(settled) => {
            HedgedResolutionError::Cas(Box::new(settled.cas_error))
        }
        CasReconcileError::UnresolvedInFlight(unresolved) => match unresolved.cause {
            CasReconcileUnresolvedCause::CasExecution(cas_err) => {
                HedgedResolutionError::Cas(cas_err)
            }
            CasReconcileUnresolvedCause::SettlementStoreCall(store_err) => {
                HedgedResolutionError::IdempotencyStore(store_err)
            }
            CasReconcileUnresolvedCause::EmittedOperationMismatch { .. }
            | CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch { .. }
            | CasReconcileUnresolvedCause::SettledFencingTokenMismatch { .. }
            | CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional
            | CasReconcileUnresolvedCause::EmittedRootMismatch { .. }
            | CasReconcileUnresolvedCause::EmittedReceiptValidation(_)
            | CasReconcileUnresolvedCause::OutcomeEncoding(_)
            | CasReconcileUnresolvedCause::OutcomeRecordBuild(_)
            | CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(_)
            | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => {
                HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                        idempotency_key: execution_context.idempotency_key(),
                        active_fencing_token: Some(active_fencing_token),
                    },
                ))
            }
        },
        CasReconcileError::IdempotencyStore(store_err) => {
            HedgedResolutionError::IdempotencyStore(store_err)
        }
        CasReconcileError::UnselectedCasMember { .. }
        | CasReconcileError::UnselectedStoreMember { .. }
        | CasReconcileError::ZeroObservationTimestamp
        | CasReconcileError::SagaRunScopeRejected
        | CasReconcileError::ReadOnlyOperationRejected { .. }
        | CasReconcileError::CasAcceptance(_)
        | CasReconcileError::StoreHolderPermissionMissing { .. }
        | CasReconcileError::UnsupportedStoreRecordVersion { .. }
        | CasReconcileError::RetryInputMismatch(_)
        | CasReconcileError::UnexpectedStoreOutputArm { .. }
        | CasReconcileError::ReclaimedRecordViolation(_) => HedgedResolutionError::ProtocolRefusal(
            Box::new(HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                idempotency_key: execution_context.idempotency_key(),
                active_fencing_token: Some(active_fencing_token),
            }),
        ),
    }
}

pub(super) async fn run_configured_inner_reconcilers(
    operation_kind: ResolutionStageOperationKind,
    remote_deps: &HedgedResolutionRemoteDeps,
    remote_config: &HedgedResolutionRemoteRuntimeConfig,
    execution_context: &ResolutionStageExecutionContext,
    active_fencing_token: FencingToken,
) -> Result<(), HedgedResolutionError> {
    match operation_kind {
        ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
            if let (Some(sub_deps), Some((sub_params, sub_payload))) = (
                remote_deps.submission_reconcile.as_ref(),
                remote_config.inner_reconcile.submission_reconcile.as_ref(),
            ) {
                reconcile_submission_lapsed_lease(
                    sub_deps,
                    sub_params.clone(),
                    sub_payload.clone(),
                )
                .await
                .map_err(|err| {
                    map_submission_reconcile_err(err, execution_context, active_fencing_token)
                })?;
            }
            if let (Some(cust_deps), Some((cust_params, cust_payload))) = (
                remote_deps.custody_reconcile.as_ref(),
                remote_config.inner_reconcile.custody_reconcile.as_ref(),
            ) {
                reconcile_custody(cust_deps, cust_params.clone(), cust_payload.clone())
                    .await
                    .map_err(|err| {
                        map_custody_reconcile_err(err, execution_context, active_fencing_token)
                    })?;
            }
            Ok(())
        }
        ResolutionStageOperationKind::PrefetchSetMatch => {
            if let (Some(sh_deps), Some((sh_params, sh_payload))) = (
                remote_deps.seed_host_reconcile.as_ref(),
                remote_config.inner_reconcile.seed_host_reconcile.as_ref(),
            ) {
                reconcile_seed_host(sh_deps, sh_params.clone(), *sh_payload)
                    .await
                    .map_err(|err| {
                        map_seed_host_reconcile_err(err, execution_context, active_fencing_token)
                    })?;
            }
            if let (Some(cas_deps), Some((cas_params, cas_payload))) = (
                remote_deps.cas_reconcile.as_ref(),
                remote_config.inner_reconcile.cas_reconcile.as_ref(),
            ) {
                reconcile_cas(cas_deps, cas_params.clone(), cas_payload.clone())
                    .await
                    .map_err(|err| {
                        map_cas_reconcile_err(err, execution_context, active_fencing_token)
                    })?;
            }
            Ok(())
        }
        ResolutionStageOperationKind::ResolvePackage
        | ResolutionStageOperationKind::SynthesizeOutagePackument
        | ResolutionStageOperationKind::EvaluateIndependenceHealth => Ok(()),
    }
}
