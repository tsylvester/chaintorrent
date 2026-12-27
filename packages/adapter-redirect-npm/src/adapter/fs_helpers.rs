//! Path projection, permission mapping, declaration-form lookup, and error wrapping helpers for [`super::fs_ops`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, IdempotencyScopeKind,
    OutputSlotCustodyMode, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use filesystem_port::call::{CallFilesystemDeps, FilesystemMemberBinding};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, FilesystemDeclaration,
    FilesystemFinalityDeclaration, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemError;
use filesystem_port::port::{
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec, ScopedRelativePath,
    ScopedRelativePathParams,
};
use redirect_port::declaration::{
    RedirectDeclarationError, RedirectOperationKind, RedirectScope, RedirectTargetBindingKind,
};
use redirect_port::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
};
use redirect_port::reconcile::ValidatedRedirectBindingParts;

use crate::error::{
    NpmRedirectError, NpmRedirectFilesystemErrorParams, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, NpmRedirectLocalPreEffectParams,
};

use super::interface::{NPMRC_TARGET_RELATIVE_PATH, NpmRedirectAdapter};

/// Shared context for private `call_filesystem` invocations.
#[derive(Clone, Copy)]
pub(super) struct FsCallContext {
    pub(super) operation: RedirectOperationKind,
    pub(super) scope: RedirectScope,
    pub(super) execution_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) binding: ValidatedRedirectBindingParts,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) deadline_millis: u64,
}

/// Maps a validated scoped binding to its intended-principal permission posture (`ProjectConfigReadWrite` on `DirectoryRootCommitted`, `FileReadWrite` on `UserConfig`).
pub(super) const fn permission_for_binding(
    binding: ValidatedRedirectBindingParts,
) -> PrincipalPermissionFormDescriptor {
    match binding {
        ValidatedRedirectBindingParts::User
        | ValidatedRedirectBindingParts::ProxyUser
        | ValidatedRedirectBindingParts::CustomRegistryUser => {
            PrincipalPermissionFormDescriptor::FileReadWrite
        }
        ValidatedRedirectBindingParts::Project { .. }
        | ValidatedRedirectBindingParts::Workspace { .. }
        | ValidatedRedirectBindingParts::ProxyDirectory { .. }
        | ValidatedRedirectBindingParts::CustomRegistryDirectory { .. } => {
            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite
        }
    }
}

/// Returns the [`RedirectTargetBindingKind`] corresponding to `binding`.
pub(super) const fn target_binding_kind_for_parts(
    binding: ValidatedRedirectBindingParts,
) -> RedirectTargetBindingKind {
    match binding {
        ValidatedRedirectBindingParts::User
        | ValidatedRedirectBindingParts::ProxyUser
        | ValidatedRedirectBindingParts::CustomRegistryUser => {
            RedirectTargetBindingKind::UserConfig
        }
        ValidatedRedirectBindingParts::Project { .. }
        | ValidatedRedirectBindingParts::Workspace { .. }
        | ValidatedRedirectBindingParts::ProxyDirectory { .. }
        | ValidatedRedirectBindingParts::CustomRegistryDirectory { .. } => {
            RedirectTargetBindingKind::DirectoryRootCommitted
        }
    }
}

/// Formats the relative path beneath `PackageManagerConfigScope` for `binding` (`".npmrc"` for `User`, scope-isolated `"{prefix}/.npmrc"` when `max_depth >= 2`).
pub(super) fn relative_path_for_binding(
    binding: ValidatedRedirectBindingParts,
    max_depth: u8,
) -> String {
    if max_depth < 2_u8 {
        return NPMRC_TARGET_RELATIVE_PATH.to_owned();
    }
    match binding {
        ValidatedRedirectBindingParts::User => NPMRC_TARGET_RELATIVE_PATH.to_owned(),
        ValidatedRedirectBindingParts::ProxyUser => format!("proxy/{NPMRC_TARGET_RELATIVE_PATH}"),
        ValidatedRedirectBindingParts::CustomRegistryUser => {
            format!("custom-registry/{NPMRC_TARGET_RELATIVE_PATH}")
        }
        ValidatedRedirectBindingParts::Project { directory_root } => {
            format!(
                "project-{}/{NPMRC_TARGET_RELATIVE_PATH}",
                short_hex_prefix(directory_root.as_bytes())
            )
        }
        ValidatedRedirectBindingParts::Workspace { directory_root } => {
            format!(
                "workspace-{}/{NPMRC_TARGET_RELATIVE_PATH}",
                short_hex_prefix(directory_root.as_bytes())
            )
        }
        ValidatedRedirectBindingParts::ProxyDirectory { directory_root } => {
            format!(
                "proxy-{}/{NPMRC_TARGET_RELATIVE_PATH}",
                short_hex_prefix(directory_root.as_bytes())
            )
        }
        ValidatedRedirectBindingParts::CustomRegistryDirectory { directory_root } => {
            format!(
                "custom-registry-{}/{NPMRC_TARGET_RELATIVE_PATH}",
                short_hex_prefix(directory_root.as_bytes())
            )
        }
    }
}

fn short_hex_prefix(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(16_usize);
    for byte in bytes.iter().take(8_usize) {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

fn select_named_path_form(
    declaration: &FilesystemDeclaration,
    needs_depth_two: bool,
) -> Option<(FilesystemPathFormDescriptor, u8)> {
    let mut best: Option<(FilesystemPathFormDescriptor, u8)> = None;
    for &form in declaration.admitted_path_forms() {
        if let FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
            max_relative_depth,
        } = form
        {
            if needs_depth_two && max_relative_depth >= 2_u8 {
                return Some((form, max_relative_depth));
            }
            if best.is_none() || (!needs_depth_two && max_relative_depth == 1_u8) {
                best = Some((form, max_relative_depth));
            }
        }
    }
    best
}

pub(super) fn build_target_path(
    declaration: &FilesystemDeclaration,
    binding: ValidatedRedirectBindingParts,
) -> Result<(FilesystemPathFormDescriptor, FilesystemTargetPath), NpmRedirectLocalDetail> {
    let needs_depth_two = !matches!(binding, ValidatedRedirectBindingParts::User);
    let Some((path_form, max_relative_depth)) =
        select_named_path_form(declaration, needs_depth_two)
    else {
        return Err(NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
            target_binding: target_binding_kind_for_parts(binding),
        });
    };
    let raw_relative_path = relative_path_for_binding(binding, max_relative_depth);
    let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams { raw_relative_path })
        .map_err(|_| NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
            target_binding: target_binding_kind_for_parts(binding),
        })?;
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
            max_relative_depth,
            relative_path,
        },
    })
    .map_err(|_| NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
        target_binding: target_binding_kind_for_parts(binding),
    })?;
    Ok((path_form, target_path))
}

/// Projects an [`ExecutionStageIdempotencyKey`] onto a [`StageIdempotencyKey`] with the exact [`IdempotencyScopeKind`] required by `filesystem-port`.
pub(super) fn project_fs_stage_key(
    key: ExecutionStageIdempotencyKey,
    scope_kind: IdempotencyScopeKind,
) -> Result<StageIdempotencyKey, NpmRedirectLocalDetail> {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: *key.correlation_id(),
        stage_identity_digest: *key.stage_identity_digest(),
        issued_at_unix_millis: key.issued_at_unix_millis(),
    })
    .map_err(|err| {
        NpmRedirectLocalDetail::RedirectDeclaration(RedirectDeclarationError::IdempotencyPrimitive(
            err,
        ))
    })
}

pub(super) fn find_admitted_write_form(
    declaration: &FilesystemDeclaration,
    permission: PrincipalPermissionFormDescriptor,
) -> Option<AtomicWriteFormDescriptor> {
    declaration
        .admitted_atomic_write_forms()
        .iter()
        .copied()
        .find(|form| {
            form.holder_scope() == FilesystemHolderScope::PackageManagerConfigScope
                && form.target_permission() == permission
                && form.replacement_policy() == AtomicTargetReplacementPolicy::ProvisionalBackupSwap
                && form.payload_persistence() == PayloadPersistenceClass::PublicOrAtRestCiphertext
                && form.optional_single_use_input().is_none()
                && form.required_merkle_root_form().is_none()
                && form.settled_output_custody() == OutputSlotCustodyMode::PublicMultiUse
        })
}

pub(super) fn find_admitted_finality(
    declaration: &FilesystemDeclaration,
    mode: FilesystemFinalityMode,
) -> Option<FilesystemFinalityDeclaration> {
    declaration
        .admitted_finality_declarations()
        .iter()
        .copied()
        .find(|decl| decl.finality_mode() == mode)
}

pub(super) fn wrap_fs_error(
    ctx: FsCallContext,
    fs_err: FilesystemError,
    post_custody: bool,
) -> Box<RedirectError> {
    match NpmRedirectError::try_from_filesystem_error(NpmRedirectFilesystemErrorParams {
        operation: ctx.operation,
        scope: Some(ctx.scope),
        execution_scope: ctx.execution_scope,
        filesystem_error: fs_err,
        unconsumed_presence_nonce: None,
    }) {
        Ok(npm_err) => Box::new(npm_err.into_redirect_error()),
        Err(_) => wrap_local_error(
            ctx,
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: target_binding_kind_for_parts(ctx.binding),
            },
            post_custody,
        ),
    }
}

pub(super) fn wrap_local_error(
    ctx: FsCallContext,
    detail: NpmRedirectLocalDetail,
    post_custody: bool,
) -> Box<RedirectError> {
    let npm_err = if post_custody {
        NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
            operation: ctx.operation,
            scope: Some(ctx.scope),
            execution_scope: ctx.execution_scope,
            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            detail,
        })
    } else {
        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
            operation: ctx.operation,
            scope: Some(ctx.scope),
            execution_scope: ctx.execution_scope,
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            detail,
            unconsumed_presence_nonce: None,
        })
    };
    Box::new(npm_err.into_redirect_error())
}

pub(super) fn make_fs_deps(adapter: &NpmRedirectAdapter) -> CallFilesystemDeps<'_> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            adapter.filesystem_member,
            FilesystemMemberBinding {
                declaration: &adapter.filesystem.declaration,
                port: adapter.filesystem.port.as_ref(),
            },
        )]),
    }
}
