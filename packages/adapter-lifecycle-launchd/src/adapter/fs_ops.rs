//! Holder-scoped `filesystem-port/call` and `filesystem-port/acceptance` helpers for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use filesystem_port::acceptance::FilesystemCompositionRefusal;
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
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorConstructorParams,
    FilesystemRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParams,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, ScopedRelativePath,
};
use lifecycle_port::declaration::LifecycleOperationKind;
use tracing::Instrument;

use crate::error::LaunchdSupervisorPhase;

use super::interface::{
    LAUNCHD_ADAPTER_TRACING_TARGET, LaunchdFilesystemCollaborator, LaunchdLifecycleAdapter,
};

const MAX_LAUNCHD_RELATIVE_DEPTH: u8 = 2;

fn scoped_fs_key(
    base: StageIdempotencyKey,
    scope_kind: IdempotencyScopeKind,
) -> StageIdempotencyKey {
    if base.scope_kind() == scope_kind {
        return base;
    }
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: *base.correlation_id(),
        stage_identity_digest: *base.stage_identity_digest(),
        issued_at_unix_millis: base.issued_at_unix_millis(),
    })
    .unwrap_or(base)
}

pub(super) fn named_path_form(holder_scope: FilesystemHolderScope) -> FilesystemPathFormDescriptor {
    FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope,
        max_relative_depth: MAX_LAUNCHD_RELATIVE_DEPTH,
    }
}

pub(super) fn resumable_finality()
-> Result<FilesystemFinalityDeclaration, FilesystemCompositionRefusal> {
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)
}

pub(super) fn compensable_finality()
-> Result<FilesystemFinalityDeclaration, FilesystemCompositionRefusal> {
    let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)?;
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Compensable,
        compensable_wiring: Some(wiring),
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)
}

pub(super) fn atomic_write_form(
    holder_scope: FilesystemHolderScope,
    replacement_policy: AtomicTargetReplacementPolicy,
    max_payload_bytes: u64,
) -> Result<AtomicWriteFormDescriptor, FilesystemCompositionRefusal> {
    AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)
}

pub(super) fn build_fs_plan(
    fs: &LaunchdFilesystemCollaborator,
    operation_kind: FilesystemOperationKind,
    atomic_write: Option<AtomicWriteFormDescriptor>,
    effect_declaration: FilesystemEffectDeclaration,
) -> Result<FilesystemStagePlanParams, FilesystemCompositionRefusal> {
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: named_path_form(fs.holder_scope),
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: atomic_write,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)?;
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: fs.holder_scope,
        operation_kind,
        expected_input_forms,
        effect_declaration,
        admits_crash_repetition: true,
        max_io_bytes: fs.max_io_bytes,
        call_deadline_millis: fs.call_deadline_millis,
    })
    .map_err(FilesystemCompositionRefusal::Declaration)
}

fn synthetic_fs_pre_effect_error(
    fs: &LaunchdFilesystemCollaborator,
    operation_kind: FilesystemOperationKind,
    idempotency_key: StageIdempotencyKey,
    optional_fencing_token: Option<FencingToken>,
) -> Box<FilesystemError> {
    let stage_context =
        FilesystemStageErrorContext::try_new(FilesystemStageErrorContextConstructorParams {
            holder_scope: fs.holder_scope,
            operation_kind,
            optional_member_identifier: Some(fs.identifier),
            optional_idempotency_key: Some(idempotency_key),
            optional_fencing_token,
            optional_principal_id: None,
            optional_merkle_root: None,
        })
        .unwrap_or_else(|_| unreachable!());
    Box::new(
        FilesystemError::try_new(FilesystemErrorConstructorParams {
            disposition: FilesystemDisposition::PreEffectFailure,
            stage_context,
            cause: FilesystemErrorCause::RefusalDetail(
                FilesystemRefusalDetail::UnselectedIdentifier {
                    identifier: fs.identifier,
                },
            ),
            optional_recovered_inputs: None,
        })
        .unwrap_or_else(|_| unreachable!()),
    )
}

struct FsDispatchArgs {
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    fs_op: FilesystemOperationKind,
    plan_params: FilesystemStagePlanParams,
    relative_path: ScopedRelativePath,
    directive: FilesystemFreshOperationDirective,
    optional_write_payload: Option<FilesystemWritePayload>,
    idempotency_key: StageIdempotencyKey,
    optional_fencing_token: Option<FencingToken>,
}

async fn dispatch_fs_fresh(
    adapter: &LaunchdLifecycleAdapter,
    args: FsDispatchArgs,
) -> Result<FilesystemOutput, Box<FilesystemError>> {
    let fs = &adapter.filesystem;
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: fs.holder_scope,
            max_relative_depth: MAX_LAUNCHD_RELATIVE_DEPTH,
            relative_path: args.relative_path,
        },
    })
    .map_err(|_| {
        synthetic_fs_pre_effect_error(
            fs,
            args.fs_op,
            args.idempotency_key,
            args.optional_fencing_token,
        )
    })?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: args.directive,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: args.optional_write_payload,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| {
        synthetic_fs_pre_effect_error(
            fs,
            args.fs_op,
            args.idempotency_key,
            args.optional_fencing_token,
        )
    })?;
    let deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            fs.identifier,
            FilesystemMemberBinding {
                declaration: &fs.declaration,
                port: fs.port.as_ref(),
            },
        )]),
    };
    let span = tracing::info_span!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        "call_filesystem",
        member = "launchd",
        operation = args.lifecycle_op.name(),
        fs_operation = args.fs_op.name(),
        phase = args.phase.name(),
    );
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: fs.identifier,
            plan_params: args.plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: args.idempotency_key,
            optional_fencing_token: args.optional_fencing_token,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(Box::new)
}

pub(super) async fn fs_read_optional_bytes(
    adapter: &LaunchdLifecycleAdapter,
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    relative_path: ScopedRelativePath,
    stage_key: StageIdempotencyKey,
) -> Result<Option<Vec<u8>>, Box<FilesystemError>> {
    let fs = &adapter.filesystem;
    let op = FilesystemOperationKind::ReadCommittedEntry;
    let key = scoped_fs_key(stage_key, IdempotencyScopeKind::InnerFamilyCall);
    let plan_params = build_fs_plan(
        fs,
        op,
        None,
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        },
    )
    .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, None))?;
    let output = dispatch_fs_fresh(
        adapter,
        FsDispatchArgs {
            lifecycle_op,
            phase,
            fs_op: op,
            plan_params,
            relative_path,
            directive: FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: None,
            },
            optional_write_payload: None,
            idempotency_key: key,
            optional_fencing_token: None,
        },
    )
    .await?;
    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => Ok(Some(bytes.clone())),
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => Ok(None),
            }
        }
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
        | FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => Ok(None),
    }
}

pub(super) struct FsAtomicWriteParams {
    pub(super) lifecycle_op: LifecycleOperationKind,
    pub(super) phase: LaunchdSupervisorPhase,
    pub(super) relative_path: ScopedRelativePath,
    pub(super) bytes: Vec<u8>,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) compensable: bool,
}

pub(super) async fn fs_atomic_write_bytes(
    adapter: &LaunchdLifecycleAdapter,
    params: FsAtomicWriteParams,
) -> Result<StagingTempKeyDescriptor, Box<FilesystemError>> {
    let fs = &adapter.filesystem;
    let op = FilesystemOperationKind::AtomicTempThenRenameWrite;
    let key = scoped_fs_key(params.stage_key, IdempotencyScopeKind::InnerFamilyCall);
    let fencing_token = params.fencing_token;
    let (replacement_policy, finality) = if params.compensable {
        (
            AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
            compensable_finality()
                .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))?,
        )
    } else {
        (
            AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
            resumable_finality()
                .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))?,
        )
    };
    let write_form = atomic_write_form(fs.holder_scope, replacement_policy, fs.max_io_bytes)
        .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))?;
    let plan_params = build_fs_plan(
        fs,
        op,
        Some(write_form),
        FilesystemEffectDeclaration::Irreversible(finality),
    )
    .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(params.bytes),
    })
    .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))?;
    let output = dispatch_fs_fresh(
        adapter,
        FsDispatchArgs {
            lifecycle_op: params.lifecycle_op,
            phase: params.phase,
            fs_op: op,
            plan_params,
            relative_path: params.relative_path,
            directive: FilesystemFreshOperationDirective::AtomicWrite,
            optional_write_payload: Some(write_payload),
            idempotency_key: key,
            optional_fencing_token: Some(fencing_token),
        },
    )
    .await?;
    match output.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(committed) => {
            Ok(committed.staging_key().clone())
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
                idempotency_key: &key,
                fencing_token,
            })
            .map_err(|_| synthetic_fs_pre_effect_error(fs, op, key, Some(fencing_token)))
        }
    }
}

struct FsSimpleOpParams {
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    fs_op: FilesystemOperationKind,
    scope: IdempotencyScopeKind,
    relative_path: ScopedRelativePath,
    directive: FilesystemFreshOperationDirective,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
}

async fn dispatch_resumable_fs_op(
    adapter: &LaunchdLifecycleAdapter,
    params: FsSimpleOpParams,
) -> Result<(), Box<FilesystemError>> {
    let fs = &adapter.filesystem;
    let key = scoped_fs_key(params.stage_key, params.scope);
    let finality = resumable_finality().map_err(|_| {
        synthetic_fs_pre_effect_error(fs, params.fs_op, key, Some(params.fencing_token))
    })?;
    let plan_params = build_fs_plan(
        fs,
        params.fs_op,
        None,
        FilesystemEffectDeclaration::Irreversible(finality),
    )
    .map_err(|_| {
        synthetic_fs_pre_effect_error(fs, params.fs_op, key, Some(params.fencing_token))
    })?;
    let _ = dispatch_fs_fresh(
        adapter,
        FsDispatchArgs {
            lifecycle_op: params.lifecycle_op,
            phase: params.phase,
            fs_op: params.fs_op,
            plan_params,
            relative_path: params.relative_path,
            directive: params.directive,
            optional_write_payload: None,
            idempotency_key: key,
            optional_fencing_token: Some(params.fencing_token),
        },
    )
    .await?;
    Ok(())
}

pub(super) async fn fs_finalize_provisional(
    adapter: &LaunchdLifecycleAdapter,
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    relative_path: ScopedRelativePath,
    provisional_staging_key: StagingTempKeyDescriptor,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
) -> Result<(), Box<FilesystemError>> {
    dispatch_resumable_fs_op(
        adapter,
        FsSimpleOpParams {
            lifecycle_op,
            phase,
            fs_op: FilesystemOperationKind::FinalizeProvisionalWrite,
            scope: IdempotencyScopeKind::SagaFinalizer,
            relative_path,
            directive: FilesystemFreshOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            },
            stage_key,
            fencing_token,
        },
    )
    .await
}

pub(super) async fn fs_compensate_provisional(
    adapter: &LaunchdLifecycleAdapter,
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    relative_path: ScopedRelativePath,
    provisional_staging_key: StagingTempKeyDescriptor,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
) -> Result<(), Box<FilesystemError>> {
    dispatch_resumable_fs_op(
        adapter,
        FsSimpleOpParams {
            lifecycle_op,
            phase,
            fs_op: FilesystemOperationKind::CompensateProvisionalWrite,
            scope: IdempotencyScopeKind::SagaCompensation,
            relative_path,
            directive: FilesystemFreshOperationDirective::CompensateProvisional {
                provisional_staging_key,
                rollback_mode: CompensableRollbackMode::RemoveNewlyCreatedTarget,
            },
            stage_key,
            fencing_token,
        },
    )
    .await
}

pub(super) async fn fs_remove_entry(
    adapter: &LaunchdLifecycleAdapter,
    lifecycle_op: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    relative_path: ScopedRelativePath,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
) -> Result<(), Box<FilesystemError>> {
    dispatch_resumable_fs_op(
        adapter,
        FsSimpleOpParams {
            lifecycle_op,
            phase,
            fs_op: FilesystemOperationKind::RemoveScopedEntry,
            scope: IdempotencyScopeKind::InnerFamilyCall,
            relative_path,
            directive: FilesystemFreshOperationDirective::RemoveEntry,
            stage_key,
            fencing_token,
        },
    )
    .await
}
