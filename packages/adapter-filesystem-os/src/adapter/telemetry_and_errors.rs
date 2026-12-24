//! Infallible [`FilesystemStageErrorContext`] assembly, direct `tracing` telemetry events, single-use recovery/commit helpers, error lifting, and output conversion for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt, SingleUseFormDescriptor,
};
use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::{
    BoxedFilesystemMemberError, FilesystemError, FilesystemErrorNewParams,
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonEmptyStageRecovery, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageRecoveredInputsParams, FilesystemStageScopeContext, FilesystemTypedFailure,
    FilesystemUnindexedHolderScope,
};
use filesystem_port::port::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams, FilesystemEntryKind,
    FilesystemOperationOutput, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParams, FilesystemReadOutcome, FilesystemSingleUseToken,
    FilesystemTargetPath,
};
use protocol_products::merkle_commitment::MerkleRootNarrowing;

use crate::error::{
    OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemErrorWrapParams,
    OsFilesystemFailureDetail, OsFilesystemPhase, OsFilesystemTypedDisposition, OsIoFailureKind,
};

use super::blocking_types::BlockingSuccess;

const fn try_narrow_mutating_op(
    op: FilesystemOperationKind,
) -> Option<FilesystemMutatingOperationKind> {
    match op {
        FilesystemOperationKind::ReadCommittedEntry => None,
        FilesystemOperationKind::EnsureScopedDirectory => {
            Some(FilesystemMutatingOperationKind::EnsureScopedDirectory)
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            Some(FilesystemMutatingOperationKind::AtomicTempThenRenameWrite)
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::FinalizeProvisionalWrite)
        }
        FilesystemOperationKind::CompensateProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::CompensateProvisionalWrite)
        }
        FilesystemOperationKind::RemoveScopedEntry => {
            Some(FilesystemMutatingOperationKind::RemoveScopedEntry)
        }
    }
}

/// Inputs for infallible [`build_stage_error_context`] assembly.
pub(super) struct StageContextBuildParams<'a> {
    pub(super) holder_scope: FilesystemHolderScope,
    pub(super) operation_kind: FilesystemOperationKind,
    pub(super) optional_member_identifier: Option<FilesystemIdentifier>,
    pub(super) optional_target_path: Option<&'a FilesystemTargetPath>,
    pub(super) optional_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) optional_fencing_token: Option<FencingToken>,
}

/// Infallibly builds [`FilesystemStageErrorContext`] via `StageIdempotencyKey::into_narrowing` and `MerkleRoot::into_narrowing`.
#[must_use]
pub(super) fn build_stage_error_context(
    params: StageContextBuildParams<'_>,
) -> FilesystemStageErrorContext {
    let scope = match params.holder_scope {
        FilesystemHolderScope::ConfigurationStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::Configuration,
                optional_principal_id: params
                    .optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::JobAndIdempotencyStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::JobAndIdempotency,
                optional_principal_id: params
                    .optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::CustodyKeyringStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
                optional_principal_id: params
                    .optional_target_path
                    .and_then(FilesystemTargetPath::optional_principal_id)
                    .cloned(),
            }
        }
        FilesystemHolderScope::PlaintextCasStore => {
            let optional_merkle_root = params
                .optional_target_path
                .and_then(FilesystemTargetPath::optional_merkle_root)
                .and_then(|root| match root.into_narrowing() {
                    MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Some(ct_root),
                    MerkleRootNarrowing::Blake3Bao1k(_) => None,
                });
            FilesystemStageScopeContext::PlaintextCas {
                optional_merkle_root,
            }
        }
        FilesystemHolderScope::CiphertextStore => FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: params
                .optional_target_path
                .and_then(FilesystemTargetPath::optional_merkle_root),
        },
        FilesystemHolderScope::IpcEndpointDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::IpcEndpointDirectory,
        },
        FilesystemHolderScope::LogsAndMetricsStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::LogsAndMetricsStore,
        },
        FilesystemHolderScope::TemporaryDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::TemporaryDirectory,
        },
        FilesystemHolderScope::ServiceLifecycleStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::ServiceLifecycleStore,
        },
        FilesystemHolderScope::PackageManagerConfigScope => {
            FilesystemStageScopeContext::Unindexed {
                holder_scope: FilesystemUnindexedHolderScope::PackageManagerConfigScope,
            }
        }
    };

    let narrowed_exec_key =
        params
            .optional_idempotency_key
            .and_then(|key| match key.into_narrowing() {
                StageIdempotencyKeyNarrowing::Execution(exec_key) => Some(exec_key),
                StageIdempotencyKeyNarrowing::SagaRun(_) => None,
            });

    let operation = match (
        try_narrow_mutating_op(params.operation_kind),
        narrowed_exec_key,
    ) {
        (None, opt_exec_key) => FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: opt_exec_key,
        },
        (Some(mut_op), None) => FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: mut_op,
        },
        (Some(mut_op), Some(exec_key)) => FilesystemStageOperationContext::KeyedMutation {
            operation_kind: mut_op,
            idempotency_key: exec_key,
            optional_fencing_token: params.optional_fencing_token,
        },
    };

    FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope,
        operation,
        optional_member_identifier: params.optional_member_identifier,
    })
}

pub(super) fn emit_setting_event(setting: &'static str, actual_value: u64, declared_limit: u64) {
    tracing::warn!(
        setting = setting,
        actual_value = actual_value,
        declared_limit = declared_limit,
        "os filesystem adapter setting threshold reached"
    );
}

pub(super) fn emit_ok_outcome_event(
    operation_kind: FilesystemOperationKind,
    applied_permission: PrincipalPermissionFormDescriptor,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        operation_kind = operation_kind.name(),
        applied_permission = applied_permission.name(),
        "os filesystem adapter invocation succeeded"
    );
}

pub(super) fn emit_err_outcome_event(error: &FilesystemError, duration_micros: u64) {
    let refusal_kind_name = error.refusal_kind().map_or("none", |k| k.name());
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = refusal_kind_name,
        has_recovered_inputs = error.has_recovered_inputs(),
        "os filesystem adapter invocation failed"
    );
}

pub(super) fn package_stage_recovered_inputs(
    optional_single_use_token: Option<FilesystemSingleUseToken>,
    optional_custody_secret_payload: Option<SecretWrapper>,
) -> Option<FilesystemRecoveredInputs> {
    match (optional_single_use_token, optional_custody_secret_payload) {
        (
            Some(FilesystemSingleUseToken::Wrapper(single_use_wrapper)),
            optional_custody_secret_payload,
        ) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper,
                    optional_custody_secret_payload,
                },
            },
        )),
        (
            Some(FilesystemSingleUseToken::DeploymentAllocation(single_use_deployment_id)),
            optional_custody_secret_payload,
        ) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::DeploymentId {
                    single_use_deployment_id,
                    optional_custody_secret_payload,
                },
            },
        )),
        (None, Some(custody_secret_payload)) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload,
                },
            },
        )),
        (None, None) => None,
    }
}

pub(super) fn commit_optional_single_use_token(
    token: Option<FilesystemSingleUseToken>,
    mode: SingleUseCommitMode,
) -> Result<Option<SingleUseCommitReceipt>, OsFilesystemFailureDetail> {
    match token {
        None => Ok(None),
        Some(FilesystemSingleUseToken::Wrapper(wrapper)) => wrapper
            .commit(SingleUseCommitParams { mode })
            .map(Some)
            .map_err(|err| OsFilesystemFailureDetail::SingleUseWrapper(err.reason)),
        Some(FilesystemSingleUseToken::DeploymentAllocation(dep)) => dep
            .commit(SingleUseCommitParams { mode })
            .map(|outcome| Some(outcome.commit_receipt))
            .map_err(|_| OsFilesystemFailureDetail::IoOperation {
                phase: OsFilesystemPhase::AtomicRename,
                io_kind: OsIoFailureKind::InvalidData,
                optional_raw_os_error: None,
            }),
    }
}

pub(super) fn lift_os_pre_custody_error(
    stage_context: FilesystemStageErrorContext,
    holder_scope: FilesystemHolderScope,
    operation_kind: FilesystemOperationKind,
    disposition: FilesystemPreCustodyDisposition,
    detail: OsFilesystemFailureDetail,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> Box<FilesystemError> {
    let os_err = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope,
        operation_kind,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition,
            optional_recovered_inputs,
        },
        detail,
    });
    Box::new(os_err.into_filesystem_error(OsFilesystemErrorWrapParams { stage_context }))
}

pub(super) fn lift_os_post_custody_error(
    stage_context: FilesystemStageErrorContext,
    holder_scope: FilesystemHolderScope,
    operation_kind: FilesystemOperationKind,
    disposition: FilesystemPostCustodyDisposition,
    detail: OsFilesystemFailureDetail,
) -> Box<FilesystemError> {
    let os_err = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope,
        operation_kind,
        typed_disposition: OsFilesystemTypedDisposition::SettledOrInFlight { disposition },
        detail,
    });
    Box::new(os_err.into_filesystem_error(OsFilesystemErrorWrapParams { stage_context }))
}

pub(super) fn make_member_value_refusal(
    stage_context: FilesystemStageErrorContext,
    source: BoxedFilesystemMemberError,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> Box<FilesystemError> {
    Box::new(FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            source,
            optional_recovered_inputs,
        },
    }))
}

pub(super) fn make_slot_refusal(
    stage_context: FilesystemStageErrorContext,
    expected_slot: FilesystemInputSlot,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> Box<FilesystemError> {
    Box::new(FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::ReceiptFormRefusal {
            expected_slot,
            optional_recovered_inputs,
        },
    }))
}

/// Converts a completed [`BlockingSuccess`] into a validated [`FilesystemOperationOutput`].
pub(super) fn build_operation_output(
    success: BlockingSuccess,
    is_fresh: bool,
    optional_commit_receipt: Option<SingleUseCommitReceipt>,
    single_use_input_form: Option<SingleUseFormDescriptor>,
) -> Result<FilesystemOperationOutput, OsFilesystemFailureDetail> {
    match success {
        BlockingSuccess::DirectoryEnsured {
            created_directory,
            staging_directory_ensured,
        } => Ok(FilesystemOperationOutput::DirectoryEnsured {
            created_directory,
            staging_directory_ensured,
        }),
        BlockingSuccess::ReadAbsent => Ok(FilesystemOperationOutput::ReadEntry(
            FilesystemReadOutcome::Absent,
        )),
        BlockingSuccess::ReadDirectory {
            observed_permission,
        } => FilesystemReadEntry::try_new(FilesystemReadEntryParams {
            entry_kind: FilesystemEntryKind::Directory,
            observed_permission,
            byte_length: 0,
            content: FilesystemReadContent::DirectoryMetadataOnly,
            optional_verified_merkle_root: None,
        })
        .map(|entry| FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)))
        .map_err(OsFilesystemFailureDetail::Port),
        BlockingSuccess::ReadRegularFile {
            observed_permission,
            byte_length,
            content,
            optional_verified_merkle_root,
        } => FilesystemReadEntry::try_new(FilesystemReadEntryParams {
            entry_kind: FilesystemEntryKind::RegularFile,
            observed_permission,
            byte_length,
            content,
            optional_verified_merkle_root,
        })
        .map(|entry| FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)))
        .map_err(OsFilesystemFailureDetail::Port),
        BlockingSuccess::AtomicWriteCommitted {
            staging_key,
            committed_byte_length,
            settlement_kind,
            provisional_backup_state,
            settled_output_custody,
            optional_verified_merkle_root,
        } => {
            let single_use_receipt = if is_fresh {
                optional_commit_receipt
            } else if settled_output_custody.is_single_use() {
                single_use_input_form.map(|form_descriptor| SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                })
            } else {
                None
            };
            FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
                staging_key,
                committed_byte_length,
                settlement_kind,
                provisional_backup_state,
                settled_output_custody,
                optional_verified_merkle_root,
                optional_single_use_commit_receipt: single_use_receipt,
            })
            .map(FilesystemOperationOutput::AtomicWriteCommitted)
            .map_err(OsFilesystemFailureDetail::Port)
        }
        BlockingSuccess::ProvisionalWriteFinalized {
            provisional_staging_key,
            retired_backup_file,
        } => Ok(FilesystemOperationOutput::ProvisionalWriteFinalized {
            provisional_staging_key,
            retired_backup_file,
        }),
        BlockingSuccess::ProvisionalWriteCompensated {
            provisional_staging_key,
            rollback_mode,
            restored_or_removed,
        } => Ok(FilesystemOperationOutput::ProvisionalWriteCompensated {
            provisional_staging_key,
            rollback_mode,
            restored_or_removed,
        }),
        BlockingSuccess::ScopedEntryRemoved {
            existed_prior_to_removal,
        } => Ok(FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal,
        }),
    }
}
