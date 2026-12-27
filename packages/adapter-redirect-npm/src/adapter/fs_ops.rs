//! Private `call_filesystem` operations confined to [`FilesystemHolderScope::PackageManagerConfigScope`] for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use filesystem_port::call::{FilesystemCallParams, call_filesystem};
use filesystem_port::declaration::{
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    StagingTempKeyDescriptor, StagingTempKeyParams,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams,
};
use redirect_port::error::RedirectError;

use crate::error::{NpmRedirectLocalDetail, NpmrcSyntaxIssueKind};

pub(super) use super::fs_helpers::{FsCallContext, target_binding_kind_for_parts};
use super::fs_helpers::{
    build_target_path, find_admitted_finality, find_admitted_write_form, make_fs_deps,
    permission_for_binding, project_fs_stage_key, wrap_fs_error, wrap_local_error,
};
use super::interface::{NpmRedirectAdapter, ZeroizingBytes};

/// Reads the confined `.npmrc` target entry via `call_filesystem` (`ReadCommittedEntry`, `ReportAbsent`).
pub(super) async fn fs_read_npmrc(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    post_custody: bool,
) -> Result<Option<ZeroizingBytes>, Box<RedirectError>> {
    let decl = &adapter.filesystem.declaration;
    let permission = permission_for_binding(ctx.binding);
    let (path_form, target_path) =
        build_target_path(decl, ctx.binding).map_err(|d| wrap_local_error(ctx, d, post_custody))?;
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: permission,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            post_custody,
        )
    })?;
    let max_io_bytes = adapter
        .settings
        .target_bounds()
        .max_npmrc_file_bytes()
        .min(decl.max_supported_io_bytes());
    let deadline_millis = ctx
        .deadline_millis
        .min(decl.max_supported_deadline_millis());
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes,
            call_deadline_millis: deadline_millis,
        })
        .map_err(|_| {
            wrap_local_error(
                ctx,
                NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                    target_binding: target_binding_kind_for_parts(ctx.binding),
                },
                post_custody,
            )
        })?;
    let fs_key = project_fs_stage_key(ctx.idempotency_key, IdempotencyScopeKind::InnerFamilyCall)
        .map_err(|d| wrap_local_error(ctx, d, post_custody))?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        },
        target_path,
        principal_permission: permission,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            post_custody,
        )
    })?;
    let deps = make_fs_deps(adapter);
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_member,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: fs_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|fs_err| wrap_fs_error(ctx, fs_err, post_custody))?;

    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent) => Ok(None),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => {
                    Ok(Some(ZeroizingBytes::new(bytes.clone())))
                }
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => Err(wrap_local_error(
                    ctx,
                    NpmRedirectLocalDetail::NpmrcParseFailed {
                        issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
                        line_number: None,
                        byte_count: None,
                    },
                    post_custody,
                )),
            }
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => Err(wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            post_custody,
        )),
    }
}

/// Atomically writes rewritten `.npmrc` bytes via `call_filesystem` (`AtomicTempThenRenameWrite`, `ProvisionalBackupSwap`) and returns the derived [`StagingTempKeyDescriptor`].
pub(super) async fn fs_atomic_write_npmrc(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    fencing_token: FencingToken,
    bytes: &ZeroizingBytes,
) -> Result<StagingTempKeyDescriptor, Box<RedirectError>> {
    let decl = &adapter.filesystem.declaration;
    let permission = permission_for_binding(ctx.binding);
    let (path_form, target_path) =
        build_target_path(decl, ctx.binding).map_err(|d| wrap_local_error(ctx, d, true))?;
    let Some(write_form) = find_admitted_write_form(decl, permission) else {
        return Err(wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            },
            true,
        ));
    };
    let Some(finality) = find_admitted_finality(decl, FilesystemFinalityMode::Compensable) else {
        return Err(wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            true,
        ));
    };
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: permission,
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            },
            true,
        )
    })?;
    let max_io_bytes = write_form
        .max_payload_bytes()
        .min(decl.max_supported_io_bytes());
    let deadline_millis = ctx
        .deadline_millis
        .min(decl.max_supported_deadline_millis());
    let admits_crash_repetition = finality.crash_repetition_policy()
        == FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition,
            max_io_bytes,
            call_deadline_millis: deadline_millis,
        })
        .map_err(|_| {
            wrap_local_error(
                ctx,
                NpmRedirectLocalDetail::NpmrcWriteFailed {
                    issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
                },
                true,
            )
        })?;
    let fs_key = project_fs_stage_key(ctx.idempotency_key, IdempotencyScopeKind::InnerFamilyCall)
        .map_err(|d| wrap_local_error(ctx, d, true))?;
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &fs_key,
        fencing_token,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
            },
            true,
        )
    })?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes.clone_bytes()),
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            },
            true,
        )
    })?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: permission,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            },
            true,
        )
    })?;
    let deps = make_fs_deps(adapter);
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_member,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: fs_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|fs_err| wrap_fs_error(ctx, fs_err, true))?;

    Ok(staging_key)
}

/// Retires a provisional `.bak` snapshot via `call_filesystem` (`FinalizeProvisionalWrite`).
pub(super) async fn fs_finalize_provisional(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    fencing_token: FencingToken,
    provisional_staging_key: StagingTempKeyDescriptor,
) -> Result<(), Box<RedirectError>> {
    run_resumable_fs_op(
        adapter,
        ctx,
        fencing_token,
        FilesystemOperationKind::FinalizeProvisionalWrite,
        IdempotencyScopeKind::SagaFinalizer,
        FilesystemFreshOperationDirective::FinalizeProvisional {
            provisional_staging_key,
        },
    )
    .await
}

/// Compensates a provisional write via `call_filesystem` (`CompensateProvisionalWrite`).
pub(super) async fn fs_compensate_provisional(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    fencing_token: FencingToken,
    provisional_staging_key: StagingTempKeyDescriptor,
    rollback_mode: CompensableRollbackMode,
) -> Result<(), Box<RedirectError>> {
    run_resumable_fs_op(
        adapter,
        ctx,
        fencing_token,
        FilesystemOperationKind::CompensateProvisionalWrite,
        IdempotencyScopeKind::SagaCompensation,
        FilesystemFreshOperationDirective::CompensateProvisional {
            provisional_staging_key,
            rollback_mode,
        },
    )
    .await
}

/// Removes a newly created `.npmrc` entry via `call_filesystem` (`RemoveScopedEntry`).
pub(super) async fn fs_remove_npmrc(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    fencing_token: FencingToken,
) -> Result<(), Box<RedirectError>> {
    run_resumable_fs_op(
        adapter,
        ctx,
        fencing_token,
        FilesystemOperationKind::RemoveScopedEntry,
        IdempotencyScopeKind::InnerFamilyCall,
        FilesystemFreshOperationDirective::RemoveEntry,
    )
    .await
}

async fn run_resumable_fs_op(
    adapter: &NpmRedirectAdapter,
    ctx: FsCallContext,
    fencing_token: FencingToken,
    operation_kind: FilesystemOperationKind,
    fs_scope_kind: IdempotencyScopeKind,
    directive: FilesystemFreshOperationDirective,
) -> Result<(), Box<RedirectError>> {
    let decl = &adapter.filesystem.declaration;
    let permission = permission_for_binding(ctx.binding);
    let (path_form, target_path) =
        build_target_path(decl, ctx.binding).map_err(|d| wrap_local_error(ctx, d, true))?;
    let Some(finality) = find_admitted_finality(decl, FilesystemFinalityMode::Resumable) else {
        return Err(wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                operation: ctx.operation,
            },
            true,
        ));
    };
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: permission,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            true,
        )
    })?;
    let deadline_millis = ctx
        .deadline_millis
        .min(decl.max_supported_deadline_millis());
    let admits_crash_repetition = finality.crash_repetition_policy()
        == FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
            operation_kind,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition,
            max_io_bytes: 0_u64,
            call_deadline_millis: deadline_millis,
        })
        .map_err(|_| {
            wrap_local_error(
                ctx,
                NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                    target_binding: target_binding_kind_for_parts(ctx.binding),
                },
                true,
            )
        })?;
    let fs_key = project_fs_stage_key(ctx.idempotency_key, fs_scope_kind)
        .map_err(|d| wrap_local_error(ctx, d, true))?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive,
        target_path,
        principal_permission: permission,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| {
        wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            true,
        )
    })?;
    let deps = make_fs_deps(adapter);
    let _ = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_member,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: fs_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|fs_err| wrap_fs_error(ctx, fs_err, true))?;
    Ok(())
}
