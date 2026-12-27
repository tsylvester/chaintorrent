//! Atomic six-store-root non-coincidence, principal permissioning, path discovery, lapsed-lease reconciliation, filesystem provisioning, and storage/CAS initialization (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).

use std::collections::{BTreeMap, BTreeSet};

use cas_port::call::call_cas;
use cas_port::reconcile::{CasReconcileError, CasReconcileUnresolvedCause, reconcile_cas};
use filesystem_port::call::call_filesystem;
use filesystem_port::reconcile::{FilesystemReconcileError, reconcile_filesystem_stage};
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStoreRootKind, StorePermissionScope,
};
use install_stage_port::port::StoreMigrationReceiptOutput;
use platform_paths_port::call::call_platform_paths;
use storage_port::call::call_storage;

use crate::declaration::CoordinatorDeclarationError;
use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{
    HostProvisioningDeps, HostProvisioningFuture, StoreRootProvisioningParams,
    StoreRootProvisioningPayload,
};

fn checkpoint_sequence_violation(operation: InstallOperationKind) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::StoresProvisioned,
            observed_checkpoint: None,
        },
        disposition_override: None,
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
    })
}

fn map_filesystem_reconcile_error(
    operation: InstallOperationKind,
    err: FilesystemReconcileError,
) -> InstallCoordinatorError {
    match err {
        FilesystemReconcileError::FilesystemPort(fs_err)
        | FilesystemReconcileError::TargetProbePort(fs_err) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(*fs_err),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
            })
        }
        FilesystemReconcileError::UnselectedFilesystemIdentifier { .. }
        | FilesystemReconcileError::ExecutionContext(_)
        | FilesystemReconcileError::Declaration(_)
        | FilesystemReconcileError::FilesystemPortConstruction(_)
        | FilesystemReconcileError::DeploymentIdentityReceipt(_)
        | FilesystemReconcileError::MerkleCommitmentReceipt(_)
        | FilesystemReconcileError::IdempotencyPrimitive(_)
        | FilesystemReconcileError::IdempotencyDeclaration(_)
        | FilesystemReconcileError::StageAcceptance(_)
        | FilesystemReconcileError::TargetProbeAcceptance(_)
        | FilesystemReconcileError::StagingCleanupAcceptance(_)
        | FilesystemReconcileError::IdempotencyStore(_)
        | FilesystemReconcileError::SupersededStagingCleanupPort(_)
        | FilesystemReconcileError::SingleUseWrapperCommit(_)
        | FilesystemReconcileError::SingleUseDeploymentCommit(_)
        | FilesystemReconcileError::UnexpectedStoreOutput { .. }
        | FilesystemReconcileError::TargetStateConflict { .. }
        | FilesystemReconcileError::EmittedFilesystemOutputMismatch { .. } => {
            checkpoint_sequence_violation(operation)
        }
    }
}

fn map_cas_reconcile_error(
    operation: InstallOperationKind,
    err: CasReconcileError,
) -> InstallCoordinatorError {
    match err {
        CasReconcileError::SettledCasFailure(settled) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(settled.cas_error),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
            })
        }
        CasReconcileError::UnresolvedInFlight(unresolved) => match unresolved.cause {
            CasReconcileUnresolvedCause::CasExecution(cas_err) => {
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(*cas_err),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                })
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
            | CasReconcileUnresolvedCause::SettlementStoreCall(_)
            | CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm { .. } => {
                checkpoint_sequence_violation(operation)
            }
        },
        CasReconcileError::UnselectedCasMember { .. }
        | CasReconcileError::UnselectedStoreMember { .. }
        | CasReconcileError::ZeroObservationTimestamp
        | CasReconcileError::SagaRunScopeRejected
        | CasReconcileError::ReadOnlyOperationRejected { .. }
        | CasReconcileError::CasAcceptance(_)
        | CasReconcileError::StoreHolderPermissionMissing { .. }
        | CasReconcileError::UnsupportedStoreRecordVersion { .. }
        | CasReconcileError::RetryInputMismatch(_)
        | CasReconcileError::IdempotencyStore(_)
        | CasReconcileError::UnexpectedStoreOutputArm { .. }
        | CasReconcileError::ReclaimedRecordViolation(_) => {
            checkpoint_sequence_violation(operation)
        }
    }
}

/// Validates six-store-root completeness, non-coincidence, and unprivileged permissioning, then discovers paths, reconciles lapsed leases, provisions store directories in ascending root order, and initializes storage and CAS (`SI-05`, `SI-14`, `SI-16`, `SI-17`, `IC-07`).
pub(crate) fn provision_or_migrate_store_roots<'a>(
    deps: &'a HostProvisioningDeps<'a>,
    params: StoreRootProvisioningParams,
    mut payload: StoreRootProvisioningPayload,
) -> HostProvisioningFuture<'a, StoreMigrationReceiptOutput> {
    Box::pin(async move {
        let mut seen_targets: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
            BTreeMap::new();
        for root in InstallStoreRootKind::ALL {
            let Some(&target) = payload.store_root_layout.root_target_assignments.get(&root) else {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::Composition(Box::new(
                            InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                                missing_root: root,
                            },
                        )),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                    },
                ));
            };
            if let Some(first_root) = seen_targets.insert(target, root) {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                            first_root,
                            second_root: Some(root),
                        },
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                    },
                ));
            }
        }

        if !payload.store_root_layout.ipc_isolated_from_store_roots {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                        first_root: InstallStoreRootKind::Configuration,
                        second_root: None,
                    },
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                },
            ));
        }

        if !params.effective_service_facility.requires_elevation() {
            for root in InstallStoreRootKind::ALL {
                if payload
                    .store_root_layout
                    .layout
                    .root_scopes()
                    .get(&root)
                    .copied()
                    == Some(StorePermissionScope::ServicePrincipalScoped)
                {
                    return Err(InstallCoordinatorError::from_refusal(
                        InstallCoordinatorRefusalErrorParams {
                            refusal: InstallCoordinatorRefusal::Declaration(Box::new(
                                CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                                    target: root.name(),
                                },
                            )),
                            disposition_override: None,
                            operation: Some(params.operation),
                            checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                        },
                    ));
                }
            }
            if payload.store_root_layout.layout.ipc_endpoint_scope()
                == StorePermissionScope::ServicePrincipalScoped
            {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::Declaration(Box::new(
                            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                                target: "ipc_endpoint_scope",
                            },
                        )),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                    },
                ));
            }
        }

        call_platform_paths(
            deps.platform_paths,
            params.platform_paths_params,
            payload.platform_paths_payload,
        )
        .await
        .map_err(|err| {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(err),
                disposition_override: None,
                operation: Some(params.operation),
                checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
            })
        })?;

        if let Some((rec_params, rec_payload)) = payload.reconcile_lapsed_filesystem {
            let Some(rec_deps) = deps.filesystem_reconcile else {
                return Err(checkpoint_sequence_violation(params.operation));
            };
            if let Err(err) = reconcile_filesystem_stage(rec_deps, rec_params, rec_payload).await {
                return Err(map_filesystem_reconcile_error(params.operation, err));
            }
        }

        payload.filesystem_requests.sort_by_key(|req| req.root);
        for req in payload.filesystem_requests {
            call_filesystem(deps.filesystem, req.params, req.payload)
                .await
                .map_err(|err| {
                    InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                    })
                })?;
        }

        call_storage(deps.storage, params.storage_params, payload.storage_payload)
            .await
            .map_err(|err| {
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(err),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                })
            })?;

        if let Some((cas_rec_params, cas_rec_payload)) = payload.reconcile_lapsed_cas {
            let Some(cas_rec_deps) = deps.cas_reconcile else {
                return Err(checkpoint_sequence_violation(params.operation));
            };
            if let Err(err) = reconcile_cas(cas_rec_deps, cas_rec_params, cas_rec_payload).await {
                return Err(map_cas_reconcile_error(params.operation, err));
            }
        }

        call_cas(deps.cas, params.cas_params, payload.cas_payload)
            .await
            .map_err(|err| {
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(err),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
                })
            })?;

        let provisioned_or_migrated_roots = if params.operation
            == InstallOperationKind::StoreRootMigration
            && !payload.store_root_layout.repointed_roots.is_empty()
        {
            payload.store_root_layout.repointed_roots
        } else {
            BTreeSet::from(InstallStoreRootKind::ALL)
        };
        let existing_user_data_preserved = params.operation.preserves_existing_user_state()
            && payload.store_root_layout.preserve_existing_populated_stores;

        Ok(StoreMigrationReceiptOutput {
            layout: payload.store_root_layout.layout,
            ipc_isolated_from_store_roots: payload.store_root_layout.ipc_isolated_from_store_roots,
            operation: params.operation,
            provisioned_or_migrated_roots,
            existing_user_data_preserved,
        })
    })
}
