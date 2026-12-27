//! Reusable `test-support` `<Type>Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitError, SingleUseCommitErrorOverrides,
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_error,
};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use redirect_port::declaration::{RedirectOperationKind, RedirectScope};
use redirect_port::error::{
    RedirectDisposition, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
};

use super::interface::{
    NpmRedirectError, NpmRedirectErrorConstructorParams, NpmRedirectErrorDetail,
    NpmRedirectErrorParts, NpmRedirectErrorSingleUseSplit, NpmRedirectFilesystemErrorParams,
    NpmRedirectIdempotencyStoreErrorParams, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, NpmRedirectLocalPreEffectParams,
    NpmRedirectSingleUseCommitErrorParams, NpmrcSyntaxIssueKind,
};
use super::{map_filesystem_disposition, map_idempotency_store_disposition};

const DEFAULT_PRESENCE_NONCE_BYTE_LENGTH: usize = 32;

fn build_default_presence_nonce() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTE_LENGTH,
        }),
        material: None,
    })
}

fn default_local_detail() -> NpmRedirectLocalDetail {
    NpmRedirectLocalDetail::NpmrcParseFailed {
        issue: NpmrcSyntaxIssueKind::MalformedDirectiveLine,
        line_number: Some(1),
        byte_count: Some(64),
    }
}

fn default_disposition_for_detail(detail: &NpmRedirectErrorDetail) -> RedirectDisposition {
    match detail {
        NpmRedirectErrorDetail::Filesystem(fs_err) => {
            map_filesystem_disposition(fs_err.disposition())
        }
        NpmRedirectErrorDetail::IdempotencyStore(store_err) => {
            map_idempotency_store_disposition(store_err.disposition())
        }
        NpmRedirectErrorDetail::NpmrcParseFailed { .. }
        | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
        | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
        | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
        | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
        | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. }
        | NpmRedirectErrorDetail::RedirectDeclaration(_)
        | NpmRedirectErrorDetail::SingleUseNonceCommit { .. } => {
            RedirectDisposition::PreEffectFailure
        }
    }
}

/// Optional field overrides for [`build_npm_redirect_local_pre_effect_params`].
#[derive(Debug, Default)]
pub struct NpmRedirectLocalPreEffectParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectPreEffectDisposition`].
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement [`NpmRedirectLocalDetail`].
    pub detail: Option<NpmRedirectLocalDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`NpmRedirectLocalPreEffectParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_npm_redirect_local_pre_effect_params(
    overrides: NpmRedirectLocalPreEffectParamsOverrides,
) -> NpmRedirectLocalPreEffectParams {
    NpmRedirectLocalPreEffectParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::ValueRefusal),
        detail: overrides.detail.unwrap_or_else(default_local_detail),
        unconsumed_presence_nonce: overrides
            .unconsumed_presence_nonce
            .unwrap_or_else(|| Some(build_default_presence_nonce())),
    }
}

/// Optional field overrides for [`build_npm_redirect_local_post_custody_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectLocalPostCustodyParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectPostCustodyDisposition`].
    pub disposition: Option<RedirectPostCustodyDisposition>,
    /// Optional replacement [`NpmRedirectLocalDetail`].
    pub detail: Option<NpmRedirectLocalDetail>,
}

/// Builds valid [`NpmRedirectLocalPostCustodyParams`].
#[must_use]
pub fn build_npm_redirect_local_post_custody_params(
    overrides: NpmRedirectLocalPostCustodyParamsOverrides,
) -> NpmRedirectLocalPostCustodyParams {
    NpmRedirectLocalPostCustodyParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::CompensateRestore),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::SagaCompensation)),
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPostCustodyDisposition::SettledPostEffectFailure),
        detail: overrides.detail.unwrap_or_else(default_local_detail),
    }
}

/// Optional field overrides for [`build_npm_redirect_single_use_commit_error_params`].
#[derive(Debug, Default)]
pub struct NpmRedirectSingleUseCommitErrorParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectPreEffectDisposition`].
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement [`SingleUseCommitError`].
    pub commit_error: Option<SingleUseCommitError>,
}

/// Builds valid [`NpmRedirectSingleUseCommitErrorParams`].
#[must_use]
pub fn build_npm_redirect_single_use_commit_error_params(
    overrides: NpmRedirectSingleUseCommitErrorParamsOverrides,
) -> NpmRedirectSingleUseCommitErrorParams {
    NpmRedirectSingleUseCommitErrorParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::ValueRefusal),
        commit_error: overrides.commit_error.unwrap_or_else(|| {
            build_single_use_commit_error(SingleUseCommitErrorOverrides {
                reason: None,
                unconsumed: Some(build_default_presence_nonce()),
            })
        }),
    }
}

/// Optional field overrides for [`build_npm_redirect_filesystem_error_params`].
#[derive(Debug, Default)]
pub struct NpmRedirectFilesystemErrorParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`FilesystemError`].
    pub filesystem_error: Option<FilesystemError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`NpmRedirectFilesystemErrorParams`] aligned with the inner [`FilesystemError`] disposition when omitted.
#[must_use]
pub fn build_npm_redirect_filesystem_error_params(
    overrides: NpmRedirectFilesystemErrorParamsOverrides,
) -> NpmRedirectFilesystemErrorParams {
    let filesystem_error = overrides
        .filesystem_error
        .unwrap_or_else(|| build_filesystem_error(FilesystemErrorOverrides::default()));
    let mapped = map_filesystem_disposition(filesystem_error.disposition());
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if mapped.admits_unconsumed_single_use() {
            Some(build_default_presence_nonce())
        } else {
            None
        }
    });
    NpmRedirectFilesystemErrorParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        filesystem_error,
        unconsumed_presence_nonce,
    }
}

/// Optional field overrides for [`build_npm_redirect_idempotency_store_error_params`].
#[derive(Debug, Default)]
pub struct NpmRedirectIdempotencyStoreErrorParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`IdempotencyStoreError`].
    pub idempotency_store_error: Option<IdempotencyStoreError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`NpmRedirectIdempotencyStoreErrorParams`] aligned with the inner [`IdempotencyStoreError`] disposition when omitted.
#[must_use]
pub fn build_npm_redirect_idempotency_store_error_params(
    overrides: NpmRedirectIdempotencyStoreErrorParamsOverrides,
) -> NpmRedirectIdempotencyStoreErrorParams {
    let idempotency_store_error = overrides.idempotency_store_error.unwrap_or_else(|| {
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
    });
    let mapped = map_idempotency_store_disposition(idempotency_store_error.disposition());
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if mapped.admits_unconsumed_single_use() {
            Some(build_default_presence_nonce())
        } else {
            None
        }
    });
    NpmRedirectIdempotencyStoreErrorParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        idempotency_store_error,
        unconsumed_presence_nonce,
    }
}

/// Optional field overrides for [`build_npm_redirect_error_constructor_params`].
#[derive(Debug, Default)]
pub struct NpmRedirectErrorConstructorParamsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectDisposition`].
    pub disposition: Option<RedirectDisposition>,
    /// Optional replacement [`NpmRedirectErrorDetail`].
    pub detail: Option<NpmRedirectErrorDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`NpmRedirectErrorConstructorParams`] aligned with `detail` and `disposition` when omitted.
#[must_use]
pub fn build_npm_redirect_error_constructor_params(
    overrides: NpmRedirectErrorConstructorParamsOverrides,
) -> NpmRedirectErrorConstructorParams {
    let detail = overrides
        .detail
        .unwrap_or_else(|| default_local_detail().into_error_detail());
    let disposition = overrides
        .disposition
        .unwrap_or_else(|| default_disposition_for_detail(&detail));
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if disposition.admits_unconsumed_single_use() {
            Some(build_default_presence_nonce())
        } else {
            None
        }
    });
    NpmRedirectErrorConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(Some(RedirectScope::Project)),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        disposition,
        detail,
        unconsumed_presence_nonce,
    }
}

/// Optional field overrides for [`build_npm_redirect_error`].
#[derive(Debug, Default)]
pub struct NpmRedirectErrorOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectDisposition`].
    pub disposition: Option<RedirectDisposition>,
    /// Optional replacement [`NpmRedirectErrorDetail`].
    pub detail: Option<NpmRedirectErrorDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a validated [`NpmRedirectError`] via [`NpmRedirectError::try_new`].
#[must_use]
pub fn build_npm_redirect_error(overrides: NpmRedirectErrorOverrides) -> NpmRedirectError {
    NpmRedirectError::try_new(build_npm_redirect_error_constructor_params(
        NpmRedirectErrorConstructorParamsOverrides {
            operation: overrides.operation,
            scope: overrides.scope,
            execution_scope: overrides.execution_scope,
            disposition: overrides.disposition,
            detail: overrides.detail,
            unconsumed_presence_nonce: overrides.unconsumed_presence_nonce,
        },
    ))
    .expect("built NpmRedirectErrorConstructorParams satisfy NpmRedirectError::try_new invariants")
}

/// Optional field overrides for [`build_npm_redirect_error_single_use_split`].
#[derive(Debug, Default)]
pub struct NpmRedirectErrorSingleUseSplitOverrides {
    /// Optional replacement [`NpmRedirectError`] (carrying `None` nonce by default).
    pub error: Option<NpmRedirectError>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`NpmRedirectErrorSingleUseSplit`] pairing a nonce-free error with an extracted presence nonce.
#[must_use]
pub fn build_npm_redirect_error_single_use_split(
    overrides: NpmRedirectErrorSingleUseSplitOverrides,
) -> NpmRedirectErrorSingleUseSplit {
    NpmRedirectErrorSingleUseSplit {
        error: overrides.error.unwrap_or_else(|| {
            build_npm_redirect_error(NpmRedirectErrorOverrides {
                unconsumed_presence_nonce: Some(None),
                ..Default::default()
            })
        }),
        unconsumed_presence_nonce: overrides
            .unconsumed_presence_nonce
            .unwrap_or_else(|| Some(build_default_presence_nonce())),
    }
}

/// Optional field overrides for [`build_npm_redirect_error_parts`].
#[derive(Debug, Default)]
pub struct NpmRedirectErrorPartsOverrides {
    /// Optional replacement [`RedirectOperationKind`].
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement `Option<RedirectScope>`.
    pub scope: Option<Option<RedirectScope>>,
    /// Optional replacement `Option<ExecutionIdempotencyScopeKind>`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`RedirectDisposition`].
    pub disposition: Option<RedirectDisposition>,
    /// Optional replacement [`NpmRedirectErrorDetail`].
    pub detail: Option<NpmRedirectErrorDetail>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub unconsumed_presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`NpmRedirectErrorParts`] aligned with `detail` and `disposition` when omitted.
#[must_use]
pub fn build_npm_redirect_error_parts(
    overrides: NpmRedirectErrorPartsOverrides,
) -> NpmRedirectErrorParts {
    let params =
        build_npm_redirect_error_constructor_params(NpmRedirectErrorConstructorParamsOverrides {
            operation: overrides.operation,
            scope: overrides.scope,
            execution_scope: overrides.execution_scope,
            disposition: overrides.disposition,
            detail: overrides.detail,
            unconsumed_presence_nonce: overrides.unconsumed_presence_nonce,
        });
    NpmRedirectErrorParts {
        operation: params.operation,
        scope: params.scope,
        execution_scope: params.execution_scope,
        disposition: params.disposition,
        detail: params.detail,
        unconsumed_presence_nonce: params.unconsumed_presence_nonce,
    }
}
