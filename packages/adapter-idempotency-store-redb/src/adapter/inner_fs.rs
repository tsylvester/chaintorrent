//! Inner `filesystem-port` directory initialization, committed snapshot read, atomic temp-then-rename persistence, and `.bak` retirement helpers for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams, ProvisionalBackupOutcome,
    StagingArtifactRole,
};

use crate::declaration::{REDB_INNER_FILESYSTEM_MAX_IO_BYTES, REDB_STORE_MAX_RELATIVE_PATH_DEPTH};
use crate::error::{RedbStorageFailureKind, RedbTypedFailureCause};

use super::interface::{
    InnerCauseBytesReturn, InnerCauseOptionBytesReturn, InnerCauseUnitReturn,
    RedbIdempotencyStoreAdapter,
};
use super::storage::{create_empty_redb_snapshot, verify_loaded_redb_snapshot};

fn custody_storage_cause(failure_kind: RedbStorageFailureKind) -> RedbTypedFailureCause {
    RedbTypedFailureCause::Storage {
        failure_kind,
        use_context_table: true,
    }
}

fn resumable_fs_finality() -> Result<FilesystemFinalityDeclaration, RedbTypedFailureCause> {
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))
}

fn fs_deps(adapter: &RedbIdempotencyStoreAdapter) -> CallFilesystemDeps<'_> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            FilesystemIdentifier::Os,
            FilesystemMemberBinding {
                declaration: &adapter.filesystem_declaration,
                port: adapter.filesystem_port.as_ref(),
            },
        )]),
    }
}

async fn ensure_directory(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    target_path: FilesystemTargetPath,
) -> InnerCauseUnitReturn {
    let finality = resumable_fs_finality()?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: target_path.path_form_descriptor(),
        principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition: true,
            max_io_bytes: 0_u64,
            call_deadline_millis: adapter.declaration.call_deadline_millis(),
        })
        .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::EnsureDirectory,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let deps = fs_deps(adapter);
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: FilesystemIdentifier::Os,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: call_key,
            optional_fencing_token: Some(adapter.coordinator.next_filesystem_fencing_token()),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|err| RedbTypedFailureCause::Filesystem(Box::new(err)))?;
    Ok(())
}

async fn read_committed_store_bytes(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
) -> InnerCauseOptionBytesReturn {
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
            relative_path: adapter.store_file_relative_path.clone(),
        },
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: target_path.path_form_descriptor(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: true,
            max_io_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
            call_deadline_millis: adapter.declaration.call_deadline_millis(),
        })
        .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        },
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let deps = fs_deps(adapter);
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: FilesystemIdentifier::Os,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: call_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|err| RedbTypedFailureCause::Filesystem(Box::new(err)))?;
    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent) => Ok(None),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => Ok(Some(bytes.clone())),
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => {
                    Err(custody_storage_cause(RedbStorageFailureKind::DatabaseOpen))
                }
            }
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            Err(custody_storage_cause(RedbStorageFailureKind::DatabaseOpen))
        }
    }
}

/// Lazily initializes directories and loads `"stores/<namespace>.redb"` via `call_filesystem`, caching the verified snapshot.
pub(super) async fn ensure_snapshot_loaded(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
) -> InnerCauseBytesReturn {
    if let Some(cached) = adapter.coordinator.committed_snapshot_clone() {
        return Ok(cached);
    }
    let root_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            includes_same_volume_staging_dir: true,
        },
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    ensure_directory(adapter, call_key, root_path).await?;

    let stores_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
            relative_path: adapter.stores_dir_relative_path.clone(),
        },
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    ensure_directory(adapter, call_key, stores_path).await?;

    let snapshot = match read_committed_store_bytes(adapter, call_key).await? {
        Some(existing_bytes) => {
            verify_loaded_redb_snapshot(&existing_bytes).map_err(custody_storage_cause)?;
            existing_bytes
        }
        None => create_empty_redb_snapshot().map_err(custody_storage_cause)?,
    };
    adapter.coordinator.set_committed_snapshot(snapshot.clone());
    Ok(snapshot)
}

/// Atomically persists an updated `redb` snapshot via `call_filesystem`, retiring any `.bak` and updating coordinator state only on success.
pub(super) async fn persist_redb_snapshot(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    new_snapshot: Vec<u8>,
) -> InnerCauseUnitReturn {
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
            relative_path: adapter.store_file_relative_path.clone(),
        },
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let finality = resumable_fs_finality()?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: target_path.path_form_descriptor(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition: true,
            max_io_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
            call_deadline_millis: adapter.declaration.call_deadline_millis(),
        })
        .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(new_snapshot.clone()),
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| custody_storage_cause(RedbStorageFailureKind::CustodyInvariant))?;
    let deps = fs_deps(adapter);
    let output = match call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: FilesystemIdentifier::Os,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: call_key,
            optional_fencing_token: Some(adapter.coordinator.next_filesystem_fencing_token()),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    {
        Ok(output) => output,
        Err(err) => {
            if !err.disposition().admits_pre_custody_recovery() {
                adapter.coordinator.clear_committed_snapshot();
            }
            return Err(RedbTypedFailureCause::Filesystem(Box::new(err)));
        }
    };
    adapter.coordinator.set_committed_snapshot(new_snapshot);

    if let FilesystemOperationOutput::AtomicWriteCommitted(committed) = output.detail()
        && committed.provisional_backup_state() == ProvisionalBackupOutcome::BackedUpPriorTarget
        && let Ok(bak_path) = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
            spec: FilesystemTargetPathSpec::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: call_key.scope_kind(),
                staging_key: committed.staging_key().clone(),
                artifact_role: StagingArtifactRole::ProvisionalBackup,
            },
        })
        && let Ok(rm_slots) = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: bak_path.path_form_descriptor(),
            principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        && let Ok(rm_plan) =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
                expected_input_forms: rm_slots,
                effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
                admits_crash_repetition: true,
                max_io_bytes: 0_u64,
                call_deadline_millis: adapter.declaration.call_deadline_millis(),
            })
        && let Ok(rm_fresh) = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
            directive: FilesystemFreshOperationDirective::RemoveEntry,
            target_path: bak_path,
            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            optional_write_payload: None,
            optional_single_use_token: None,
            optional_merkle_root: None,
        })
    {
        let _ = call_filesystem(
            &deps,
            FilesystemCallParams {
                identifier: FilesystemIdentifier::Os,
                plan_params: rm_plan,
            },
            FilesystemPortCallPayload {
                idempotency_key: call_key,
                optional_fencing_token: Some(adapter.coordinator.next_filesystem_fencing_token()),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(rm_fresh),
            },
        )
        .await;
    }
    Ok(())
}
