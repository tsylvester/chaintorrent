//! Reversible npm package-manager redirect with mandatory pre-change backup snapshot and uninstall restoration (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).

use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, RedirectFormDescriptor,
};
use install_stage_port::port::RedirectBackupReceiptOutput;
use redirect_port::call::call_redirect;
use redirect_port::reconcile::{RedirectReconcileError, reconcile_redirect};

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{
    HostProvisioningDeps, HostProvisioningFuture, RedirectProvisioningParams,
    RedirectProvisioningPayload,
};

fn redirect_checkpoint_violation(operation: InstallOperationKind) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::RedirectApplied,
            observed_checkpoint: None,
        },
        disposition_override: None,
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::RedirectApplied),
    })
}

fn map_redirect_reconcile_error(
    operation: InstallOperationKind,
    err: RedirectReconcileError,
) -> InstallCoordinatorError {
    match err {
        RedirectReconcileError::RedirectPort(red_err) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(*red_err),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::RedirectApplied),
            })
        }
        RedirectReconcileError::RefusalSettlement(failure) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(failure.redirect_error),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::RedirectApplied),
            })
        }
        RedirectReconcileError::UnselectedMember { .. }
        | RedirectReconcileError::ZeroStartTimestamp
        | RedirectReconcileError::Acceptance(_)
        | RedirectReconcileError::ObservePayload(_)
        | RedirectReconcileError::PriorSnapshotFormMismatch(_)
        | RedirectReconcileError::IdempotencyStore(_)
        | RedirectReconcileError::CustodySlotMismatch { .. }
        | RedirectReconcileError::UnexpectedStoreOutput { .. }
        | RedirectReconcileError::SettledSlotDecode(_)
        | RedirectReconcileError::ObservationReceipt(_)
        | RedirectReconcileError::EmittedOutputReceipt(_)
        | RedirectReconcileError::OutcomeRecordAssembly(_) => {
            redirect_checkpoint_violation(operation)
        }
    }
}

/// Applies an accepted reversible package-manager redirect or restores prior configuration on uninstall, requiring an authenticated pre-change backup snapshot `MerkleRoot` (`SI-07`, `SI-08`, `SI-18`, `IC-06`, `IC-07`).
pub(crate) fn apply_or_restore_redirect<'a>(
    deps: &'a HostProvisioningDeps<'a>,
    params: RedirectProvisioningParams,
    payload: RedirectProvisioningPayload,
) -> HostProvisioningFuture<'a, Option<RedirectBackupReceiptOutput>> {
    Box::pin(async move {
        let (redirect_form, scope, restored_prior_configuration) =
            if params.operation == InstallOperationKind::StatePreservingUninstall {
                if !payload.restore_package_manager_config {
                    return Ok(None);
                }
                (None, params.fallback_scope, true)
            } else {
                match payload.redirect_config {
                    None => return Ok(None),
                    Some(cfg) => match cfg.form {
                        RedirectFormDescriptor::DeclinedNoMutation => return Ok(None),
                        RedirectFormDescriptor::AcceptedWithBackup { scope, .. } => {
                            (Some(cfg.form), scope, false)
                        }
                    },
                }
            };

        let Some(snapshot_root) = payload.prior_backup_snapshot_root else {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::RedirectBackupMissing { scope },
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::RedirectApplied),
                },
            ));
        };

        if let Some((rec_params, rec_payload)) = payload.reconcile_lapsed_redirect {
            let Some(rec_deps) = deps.redirect_reconcile else {
                return Err(redirect_checkpoint_violation(params.operation));
            };
            if let Err(err) = reconcile_redirect(rec_deps, rec_params, rec_payload).await {
                return Err(map_redirect_reconcile_error(params.operation, err));
            }
        }

        let Some((red_params, red_payload)) = payload.redirect_dispatch else {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::RedirectBackupMissing { scope },
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::RedirectApplied),
                },
            ));
        };

        call_redirect(deps.redirect, red_params, red_payload)
            .await
            .map_err(|err| {
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(err),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::RedirectApplied),
                })
            })?;

        Ok(Some(RedirectBackupReceiptOutput {
            redirect_form,
            backup_snapshot_required: true,
            backup_snapshot_root: snapshot_root,
            restored_prior_configuration,
        }))
    })
}
