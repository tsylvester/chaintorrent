//! Holder-scoped `filesystem-port/call` helpers wrapped in secret-free `tracing` child spans for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotForms, FilesystemInputSlotFormsParams, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::error::FilesystemError;
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, ProvisionalBackupOutcome, ScopedRelativePath,
    ScopedRelativePathParams,
};
use tracing::Instrument;

use super::interface::{SYSTEMD_ADAPTER_TRACING_TARGET, SystemdLifecycleAdapter};
use super::supervisor::SystemdUnitScopeKey;

const FS_MAX_RELATIVE_DEPTH: u8 = 4_u8;
const FS_DEFAULT_MAX_IO_BYTES: u64 = 65_536_u64;

/// Builds a canonical `InnerFamilyCall` [`StageIdempotencyKey`] derived from `key` for auxiliary read/write/remove filesystem calls.
pub(super) fn inner_fs_stage_key(key: ExecutionStageIdempotencyKey) -> StageIdempotencyKey {
    let wide = key.into_stage_idempotency_key();
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        correlation_id: *wide.correlation_id(),
        stage_identity_digest: *wide.stage_identity_digest(),
        issued_at_unix_millis: wide.issued_at_unix_millis(),
    })
    .unwrap_or(wide)
}

/// Builds a canonical `StageIdempotencyKey` with the requested `scope_kind` for saga-leg filesystem calls.
pub(super) fn scoped_fs_stage_key(
    key: ExecutionStageIdempotencyKey,
    scope_kind: IdempotencyScopeKind,
) -> StageIdempotencyKey {
    let wide = key.into_stage_idempotency_key();
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: *wide.correlation_id(),
        stage_identity_digest: *wide.stage_identity_digest(),
        issued_at_unix_millis: wide.issued_at_unix_millis(),
    })
    .unwrap_or(wide)
}

pub(super) fn lock_rel_path(key: &SystemdUnitScopeKey) -> String {
    format!(
        "locks/{}/{}/{}-{}.lock",
        key.privilege_scope.wire_code(),
        key.lock_scope.wire_code(),
        key.principal_id_form.wire_code(),
        key.service_unit_id.as_str(),
    )
}

pub(super) fn unit_rel_path(key: &SystemdUnitScopeKey) -> String {
    format!(
        "units/{}/{}/{}-{}.service",
        key.privilege_scope.wire_code(),
        key.lock_scope.wire_code(),
        key.principal_id_form.wire_code(),
        key.service_unit_id.as_str(),
    )
}

pub(super) fn service_meta_rel_path(key: &SystemdUnitScopeKey) -> String {
    format!(
        "meta/{}/{}/{}-{}.json",
        key.privilege_scope.wire_code(),
        key.lock_scope.wire_code(),
        key.principal_id_form.wire_code(),
        key.service_unit_id.as_str(),
    )
}

pub(super) fn provisional_meta_rel_path(key: &SystemdUnitScopeKey) -> String {
    format!(
        "prov/{}/{}/{}-{}.json",
        key.privilege_scope.wire_code(),
        key.lock_scope.wire_code(),
        key.principal_id_form.wire_code(),
        key.service_unit_id.as_str(),
    )
}

pub(super) fn staged_command_rel_path(stage_key: ExecutionStageIdempotencyKey) -> String {
    let wide = stage_key.into_stage_idempotency_key();
    let mut hex = String::with_capacity(32);
    for byte in &wide.correlation_id()[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    for byte in &wide.stage_identity_digest()[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("staged/{hex}.cmd")
}

fn named_target_path(raw_relative_path: &str) -> Result<FilesystemTargetPath, String> {
    let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: raw_relative_path.to_owned(),
    })
    .map_err(|e| e.to_string())?;
    FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            max_relative_depth: FS_MAX_RELATIVE_DEPTH,
            relative_path,
        },
    })
    .map_err(|e| e.to_string())
}

fn named_path_form() -> FilesystemPathFormDescriptor {
    FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        max_relative_depth: FS_MAX_RELATIVE_DEPTH,
    }
}

fn effective_fs_limits(adapter: &SystemdLifecycleAdapter) -> (u64, u64) {
    let max_io =
        FS_DEFAULT_MAX_IO_BYTES.min(adapter.filesystem_declaration.max_supported_io_bytes());
    let deadline = adapter.settings.supervisor_deadline_millis().min(
        adapter
            .filesystem_declaration
            .max_supported_deadline_millis(),
    );
    (max_io, deadline)
}

fn resumable_finality() -> FilesystemFinalityDeclaration {
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .unwrap_or_else(|err| unreachable!("valid resumable finality: {err}"))
}

fn compensable_finality() -> FilesystemFinalityDeclaration {
    let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    })
    .unwrap_or_else(|err| unreachable!("valid compensable wiring: {err}"));
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Compensable,
        compensable_wiring: Some(wiring),
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .unwrap_or_else(|err| unreachable!("valid compensable finality: {err}"))
}

fn fs_deps<'a>(adapter: &'a SystemdLifecycleAdapter) -> CallFilesystemDeps<'a> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            adapter.filesystem_identifier,
            FilesystemMemberBinding {
                declaration: &adapter.filesystem_declaration,
                port: adapter.filesystem_port.as_ref(),
            },
        )]),
    }
}

/// Reads an optional regular file beneath `ServiceLifecycleStore` with `FilesystemMissingEntryPolicy::ReportAbsent`.
pub(super) async fn fs_read_optional(
    adapter: &SystemdLifecycleAdapter,
    key: ExecutionStageIdempotencyKey,
    raw_relative_path: &str,
) -> Result<Option<Vec<u8>>, Box<FilesystemError>> {
    let (max_io, deadline) = effective_fs_limits(adapter);
    let target_path = named_target_path(raw_relative_path)
        .unwrap_or_else(|err| unreachable!("canonical relative path '{raw_relative_path}': {err}"));
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|err| unreachable!("valid read input slots: {err}"));
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: max_io,
            call_deadline_millis: deadline,
        })
        .unwrap_or_else(|err| unreachable!("valid read stage plan: {err}"));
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
    .unwrap_or_else(|err| unreachable!("valid read fresh input: {}", err.reason()));
    let deps = fs_deps(adapter);
    let span = tracing::info_span!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        "systemd_lifecycle_filesystem_call",
        operation = FilesystemOperationKind::ReadCommittedEntry.name(),
        holder_scope = FilesystemHolderScope::ServiceLifecycleStore.name(),
    );
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: inner_fs_stage_key(key),
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)?;

    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent) => Ok(None),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => Ok(Some(bytes.clone())),
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => Ok(None),
            }
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => Ok(None),
    }
}

/// Captures the staging key and backup state returned by a provisional atomic write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProvisionalWriteRecord {
    pub(super) staging_key: StagingTempKeyDescriptor,
    pub(super) had_prior_target: bool,
}

/// Writes bytes atomically beneath `ServiceLifecycleStore` using `OverwriteOrCreate` or `ProvisionalBackupSwap`.
pub(super) async fn fs_write_atomic(
    adapter: &SystemdLifecycleAdapter,
    key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    raw_relative_path: &str,
    bytes: Vec<u8>,
    provisional: bool,
) -> Result<Option<ProvisionalWriteRecord>, Box<FilesystemError>> {
    let (max_io, deadline) = effective_fs_limits(adapter);
    let target_path = named_target_path(raw_relative_path)
        .unwrap_or_else(|err| unreachable!("canonical relative path '{raw_relative_path}': {err}"));
    let replacement_policy = if provisional {
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap
    } else {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: max_io,
    })
    .unwrap_or_else(|err| unreachable!("valid write form: {err}"));
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|err| unreachable!("valid write input slots: {err}"));
    let finality = if provisional {
        compensable_finality()
    } else {
        resumable_finality()
    };
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition: true,
            max_io_bytes: max_io,
            call_deadline_millis: deadline,
        })
        .unwrap_or_else(|err| unreachable!("valid write stage plan: {err}"));
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes),
    })
    .unwrap_or_else(|err| unreachable!("valid write payload: {err}"));
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .unwrap_or_else(|err| unreachable!("valid write fresh input: {}", err.reason()));
    let deps = fs_deps(adapter);
    let span = tracing::info_span!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        "systemd_lifecycle_filesystem_call",
        operation = FilesystemOperationKind::AtomicTempThenRenameWrite.name(),
        holder_scope = FilesystemHolderScope::ServiceLifecycleStore.name(),
    );
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: inner_fs_stage_key(key),
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)?;

    if !provisional {
        return Ok(None);
    }
    match output.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(committed) => {
            let had_prior_target = matches!(
                committed.provisional_backup_state(),
                ProvisionalBackupOutcome::BackedUpPriorTarget
            );
            Ok(Some(ProvisionalWriteRecord {
                staging_key: committed.staging_key().clone(),
                had_prior_target,
            }))
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => Ok(None),
    }
}

/// Finalizes a provisional unit-file write via `FinalizeProvisionalWrite` under `SagaFinalizer`.
pub(super) async fn fs_finalize_provisional(
    adapter: &SystemdLifecycleAdapter,
    key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    raw_relative_path: &str,
    staging_key: StagingTempKeyDescriptor,
) -> Result<(), Box<FilesystemError>> {
    let (max_io, deadline) = effective_fs_limits(adapter);
    let target_path = named_target_path(raw_relative_path)
        .unwrap_or_else(|err| unreachable!("canonical relative path '{raw_relative_path}': {err}"));
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|err| unreachable!("valid finalize input slots: {err}"));
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable_finality()),
            admits_crash_repetition: true,
            max_io_bytes: max_io,
            call_deadline_millis: deadline,
        })
        .unwrap_or_else(|err| unreachable!("valid finalize stage plan: {err}"));
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::FinalizeProvisional {
            provisional_staging_key: staging_key,
        },
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .unwrap_or_else(|err| unreachable!("valid finalize fresh input: {}", err.reason()));
    let deps = fs_deps(adapter);
    let span = tracing::info_span!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        "systemd_lifecycle_filesystem_call",
        operation = FilesystemOperationKind::FinalizeProvisionalWrite.name(),
        holder_scope = FilesystemHolderScope::ServiceLifecycleStore.name(),
    );
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: scoped_fs_stage_key(key, IdempotencyScopeKind::SagaFinalizer),
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)?;
    Ok(())
}

/// Rolls back a provisional unit-file write via `CompensateProvisionalWrite` under `SagaCompensation`.
pub(super) async fn fs_compensate_provisional(
    adapter: &SystemdLifecycleAdapter,
    key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    raw_relative_path: &str,
    staging_key: StagingTempKeyDescriptor,
    rollback_mode: CompensableRollbackMode,
) -> Result<(), Box<FilesystemError>> {
    let (max_io, deadline) = effective_fs_limits(adapter);
    let target_path = named_target_path(raw_relative_path)
        .unwrap_or_else(|err| unreachable!("canonical relative path '{raw_relative_path}': {err}"));
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|err| unreachable!("valid compensate input slots: {err}"));
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::CompensateProvisionalWrite,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable_finality()),
            admits_crash_repetition: true,
            max_io_bytes: max_io,
            call_deadline_millis: deadline,
        })
        .unwrap_or_else(|err| unreachable!("valid compensate stage plan: {err}"));
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::CompensateProvisional {
            provisional_staging_key: staging_key,
            rollback_mode,
        },
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .unwrap_or_else(|err| unreachable!("valid compensate fresh input: {}", err.reason()));
    let deps = fs_deps(adapter);
    let span = tracing::info_span!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        "systemd_lifecycle_filesystem_call",
        operation = FilesystemOperationKind::CompensateProvisionalWrite.name(),
        holder_scope = FilesystemHolderScope::ServiceLifecycleStore.name(),
    );
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: scoped_fs_stage_key(key, IdempotencyScopeKind::SagaCompensation),
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)?;
    Ok(())
}

/// Removes a scoped entry beneath `ServiceLifecycleStore` via `RemoveScopedEntry`.
pub(super) async fn fs_remove_entry(
    adapter: &SystemdLifecycleAdapter,
    key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    raw_relative_path: &str,
) -> Result<(), Box<FilesystemError>> {
    let (max_io, deadline) = effective_fs_limits(adapter);
    let target_path = named_target_path(raw_relative_path)
        .unwrap_or_else(|err| unreachable!("canonical relative path '{raw_relative_path}': {err}"));
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|err| unreachable!("valid remove input slots: {err}"));
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable_finality()),
            admits_crash_repetition: true,
            max_io_bytes: max_io,
            call_deadline_millis: deadline,
        })
        .unwrap_or_else(|err| unreachable!("valid remove stage plan: {err}"));
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::RemoveEntry,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .unwrap_or_else(|err| unreachable!("valid remove fresh input: {}", err.reason()));
    let deps = fs_deps(adapter);
    let span = tracing::info_span!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        "systemd_lifecycle_filesystem_call",
        operation = FilesystemOperationKind::RemoveScopedEntry.name(),
        holder_scope = FilesystemHolderScope::ServiceLifecycleStore.name(),
    );
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: inner_fs_stage_key(key),
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)?;
    Ok(())
}
