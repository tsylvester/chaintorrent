//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleUnitName,
    LifecycleUnitNameConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_unit_name,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecyclePostCustodyDisposition,
    LifecyclePreCustodyDisposition,
};

use super::interface::{
    FromFilesystemErrorParams, FromIdempotencyStoreErrorParams, LaunchdErrorConstructionError,
    LaunchdErrorConstructionReason, LaunchdErrorContext, LaunchdErrorContextParams,
    LaunchdLifecycleError, LaunchdLifecycleErrorCause, LaunchdLifecycleErrorConstructorParams,
    LaunchdLifecycleErrorParts, LaunchdLifecycleErrorSpec, LaunchdLifecycleErrorVerifiedParams,
    LaunchdLocalFailureBoundaryParams, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};

/// Optional field overrides for [`build_launchd_local_failure_new_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureNewParamsOverrides {
    /// Optional replacement local failure kind.
    pub kind: Option<LaunchdLocalFailureKind>,
    /// Optional replacement supervisor phase.
    pub phase: Option<LaunchdSupervisorPhase>,
    /// Optional replacement numeric exit code (`Some(None)` clears exit code).
    pub exit_code: Option<Option<i32>>,
}

/// Builds valid [`LaunchdLocalFailureNewParams`].
#[must_use]
pub fn build_launchd_local_failure_new_params(
    overrides: LaunchdLocalFailureNewParamsOverrides,
) -> LaunchdLocalFailureNewParams {
    LaunchdLocalFailureNewParams {
        kind: overrides
            .kind
            .unwrap_or(LaunchdLocalFailureKind::SupervisorInvocation),
        phase: overrides
            .phase
            .unwrap_or(LaunchdSupervisorPhase::DomainControl),
        exit_code: overrides.exit_code.unwrap_or(Some(113)),
    }
}

/// Optional field overrides for [`build_launchd_local_failure_boundary_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureBoundaryParamsOverrides {
    /// Optional replacement local failure kind.
    pub kind: Option<LaunchdLocalFailureKind>,
    /// Optional replacement supervisor phase.
    pub phase: Option<LaunchdSupervisorPhase>,
    /// Optional replacement numeric exit code (`Some(None)` clears exit code).
    pub exit_code: Option<Option<i32>>,
    /// Optional replacement diagnostic summary (`Some(None)` clears summary).
    pub diagnostic_summary: Option<Option<String>>,
}

/// Builds valid [`LaunchdLocalFailureBoundaryParams`].
#[must_use]
pub fn build_launchd_local_failure_boundary_params(
    overrides: LaunchdLocalFailureBoundaryParamsOverrides,
) -> LaunchdLocalFailureBoundaryParams {
    LaunchdLocalFailureBoundaryParams {
        kind: overrides
            .kind
            .unwrap_or(LaunchdLocalFailureKind::SupervisorInvocation),
        phase: overrides
            .phase
            .unwrap_or(LaunchdSupervisorPhase::DomainControl),
        exit_code: overrides.exit_code.unwrap_or(Some(113)),
        diagnostic_summary: overrides
            .diagnostic_summary
            .unwrap_or_else(|| Some("launchctl bootstrap returned non-zero status".to_owned())),
    }
}

/// Optional field overrides for [`build_launchd_local_failure_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLocalFailureDetailOverrides {
    /// Optional replacement local failure kind.
    pub kind: Option<LaunchdLocalFailureKind>,
    /// Optional replacement supervisor phase.
    pub phase: Option<LaunchdSupervisorPhase>,
    /// Optional replacement numeric exit code (`Some(None)` clears exit code).
    pub exit_code: Option<Option<i32>>,
    /// Optional replacement diagnostic summary (`Some(None)` clears summary).
    pub diagnostic_summary: Option<Option<String>>,
}

/// Builds a valid [`LaunchdLocalFailureDetail`], normalizing via [`LaunchdLocalFailureDetail::try_new`] with infallible fallback.
#[must_use]
pub fn build_launchd_local_failure_detail(
    overrides: LaunchdLocalFailureDetailOverrides,
) -> LaunchdLocalFailureDetail {
    let kind = overrides
        .kind
        .unwrap_or(LaunchdLocalFailureKind::SupervisorInvocation);
    let phase = overrides
        .phase
        .unwrap_or(LaunchdSupervisorPhase::DomainControl);
    let exit_code = overrides.exit_code.unwrap_or(Some(113));
    let diagnostic_summary = overrides.diagnostic_summary.unwrap_or(None);
    LaunchdLocalFailureDetail::try_new(LaunchdLocalFailureBoundaryParams {
        kind,
        phase,
        exit_code,
        diagnostic_summary,
    })
    .unwrap_or_else(|_| {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind,
            phase,
            exit_code,
        })
    })
}

/// Optional field overrides for [`build_launchd_error_context_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdErrorContextParamsOverrides {
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement lifecycle privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement single-instance lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement target unit name (`Some(None)` clears unit name).
    pub unit_name: Option<Option<LifecycleUnitName>>,
    /// Optional replacement fencing token (`Some(None)` clears fencing token).
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid [`LaunchdErrorContextParams`].
#[must_use]
pub fn build_launchd_error_context_params(
    overrides: LaunchdErrorContextParamsOverrides,
) -> LaunchdErrorContextParams {
    LaunchdErrorContextParams {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::InstallService),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        unit_name: overrides.unit_name.unwrap_or_else(|| {
            Some(build_lifecycle_unit_name(
                LifecycleUnitNameConstructorParamsOverrides::default(),
            ))
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_launchd_error_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdErrorContextOverrides {
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement lifecycle privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement single-instance lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement target unit name (`Some(None)` clears unit name).
    pub unit_name: Option<Option<LifecycleUnitName>>,
    /// Optional replacement fencing token (`Some(None)` clears fencing token).
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`LaunchdErrorContext`] via [`LaunchdErrorContext::new`].
#[must_use]
pub fn build_launchd_error_context(overrides: LaunchdErrorContextOverrides) -> LaunchdErrorContext {
    LaunchdErrorContext::new(build_launchd_error_context_params(
        LaunchdErrorContextParamsOverrides {
            operation: overrides.operation,
            privilege_scope: overrides.privilege_scope,
            lock_scope: overrides.lock_scope,
            unit_name: overrides.unit_name,
            fencing_token: overrides.fencing_token,
        },
    ))
}

/// Optional field overrides for [`build_launchd_lifecycle_error_verified_params`].
#[derive(Debug, Default)]
pub struct LaunchdLifecycleErrorVerifiedParamsOverrides {
    /// Optional replacement verified error specification.
    pub spec: Option<LaunchdLifecycleErrorSpec>,
}

/// Builds valid [`LaunchdLifecycleErrorVerifiedParams`] defaulting to a pre-custody local failure carrying an unconsumed authorization.
#[must_use]
pub fn build_launchd_lifecycle_error_verified_params(
    overrides: LaunchdLifecycleErrorVerifiedParamsOverrides,
) -> LaunchdLifecycleErrorVerifiedParams {
    LaunchdLifecycleErrorVerifiedParams {
        spec: overrides
            .spec
            .unwrap_or_else(|| LaunchdLifecycleErrorSpec::PreCustody {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                context: build_launchd_error_context(LaunchdErrorContextOverrides::default()),
                cause: LaunchdLifecycleErrorCause::Local(build_launchd_local_failure_detail(
                    LaunchdLocalFailureDetailOverrides::default(),
                )),
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )),
            }),
    }
}

fn default_unconsumed_authorization_for_disposition(
    disposition: LifecycleDisposition,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match disposition.into_narrowing() {
        LifecycleDispositionNarrowing::PreCustody(_) => {
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))
        }
        LifecycleDispositionNarrowing::AfterCustodyHandoff(_) => None,
    }
}

/// Optional field overrides for [`build_launchd_lifecycle_error_constructor_params`].
#[derive(Default)]
pub struct LaunchdLifecycleErrorConstructorParamsOverrides {
    /// Optional replacement lifecycle failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement validated error context.
    pub context: Option<LaunchdErrorContext>,
    /// Optional replacement local or preserved inner cause.
    pub cause: Option<LaunchdLifecycleErrorCause>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`LaunchdLifecycleErrorConstructorParams`], aligning default `unconsumed_authorization` presence with `disposition`.
#[must_use]
pub fn build_launchd_lifecycle_error_constructor_params(
    overrides: LaunchdLifecycleErrorConstructorParamsOverrides,
) -> LaunchdLifecycleErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(LifecycleDisposition::PreEffectFailure);
    let context = overrides
        .context
        .unwrap_or_else(|| build_launchd_error_context(LaunchdErrorContextOverrides::default()));
    let cause = overrides.cause.unwrap_or_else(|| {
        LaunchdLifecycleErrorCause::Local(build_launchd_local_failure_detail(
            LaunchdLocalFailureDetailOverrides::default(),
        ))
    });
    let unconsumed_authorization = overrides
        .unconsumed_authorization
        .unwrap_or_else(|| default_unconsumed_authorization_for_disposition(disposition));
    LaunchdLifecycleErrorConstructorParams {
        disposition,
        context,
        cause,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_from_filesystem_error_params`].
#[derive(Default)]
pub struct FromFilesystemErrorParamsOverrides {
    /// Optional replacement validated error context.
    pub context: Option<LaunchdErrorContext>,
    /// Optional replacement inner [`FilesystemError`].
    pub error: Option<FilesystemError>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`FromFilesystemErrorParams`], aligning default `unconsumed_authorization` presence with `error.disposition()`.
#[must_use]
pub fn build_from_filesystem_error_params(
    overrides: FromFilesystemErrorParamsOverrides,
) -> FromFilesystemErrorParams {
    let context = overrides
        .context
        .unwrap_or_else(|| build_launchd_error_context(LaunchdErrorContextOverrides::default()));
    let error = overrides
        .error
        .unwrap_or_else(|| build_filesystem_error(FilesystemErrorOverrides::default()));
    let mapped_disposition = super::map_filesystem_disposition(error.disposition());
    let unconsumed_authorization = overrides
        .unconsumed_authorization
        .unwrap_or_else(|| default_unconsumed_authorization_for_disposition(mapped_disposition));
    FromFilesystemErrorParams {
        context,
        error,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_from_idempotency_store_error_params`].
#[derive(Default)]
pub struct FromIdempotencyStoreErrorParamsOverrides {
    /// Optional replacement validated error context.
    pub context: Option<LaunchdErrorContext>,
    /// Optional replacement inner [`IdempotencyStoreError`].
    pub error: Option<IdempotencyStoreError>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`FromIdempotencyStoreErrorParams`], aligning default `unconsumed_authorization` presence with `error.disposition()`.
#[must_use]
pub fn build_from_idempotency_store_error_params(
    overrides: FromIdempotencyStoreErrorParamsOverrides,
) -> FromIdempotencyStoreErrorParams {
    let context = overrides
        .context
        .unwrap_or_else(|| build_launchd_error_context(LaunchdErrorContextOverrides::default()));
    let error = overrides.error.unwrap_or_else(|| {
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
    });
    let mapped_disposition = super::map_idempotency_store_disposition(error.disposition());
    let unconsumed_authorization = overrides
        .unconsumed_authorization
        .unwrap_or_else(|| default_unconsumed_authorization_for_disposition(mapped_disposition));
    FromIdempotencyStoreErrorParams {
        context,
        error,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_launchd_lifecycle_error_parts`].
#[derive(Default)]
pub struct LaunchdLifecycleErrorPartsOverrides {
    /// Optional replacement lifecycle failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement validated error context.
    pub context: Option<LaunchdErrorContext>,
    /// Optional replacement local or preserved inner cause.
    pub cause: Option<LaunchdLifecycleErrorCause>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`LaunchdLifecycleErrorParts`].
#[must_use]
pub fn build_launchd_lifecycle_error_parts(
    overrides: LaunchdLifecycleErrorPartsOverrides,
) -> LaunchdLifecycleErrorParts {
    let params = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            context: overrides.context,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        },
    );
    LaunchdLifecycleErrorParts {
        disposition: params.disposition,
        context: params.context,
        cause: params.cause,
        unconsumed_authorization: params.unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_launchd_error_construction_error`].
#[derive(Default)]
pub struct LaunchdErrorConstructionErrorOverrides {
    /// Optional replacement closed construction refusal reason.
    pub reason: Option<LaunchdErrorConstructionReason>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a valid [`LaunchdErrorConstructionError`] without panicking or calling `expect`.
#[must_use]
pub fn build_launchd_error_construction_error(
    overrides: LaunchdErrorConstructionErrorOverrides,
) -> LaunchdErrorConstructionError {
    let reason = overrides.reason.unwrap_or(
        LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
        },
    );
    let unconsumed_authorization =
        overrides
            .unconsumed_authorization
            .unwrap_or_else(|| match reason {
                LaunchdErrorConstructionReason::PostCustodyAuthorizationForbidden { .. } => {
                    Some(build_single_use_lifecycle_authorization_product(
                        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                    ))
                }
                LaunchdErrorConstructionReason::EmptyDiagnosticSummary
                | LaunchdErrorConstructionReason::DiagnosticSummaryExceedsMaximum { .. }
                | LaunchdErrorConstructionReason::DiagnosticSummaryContainsControlChars => None,
            });
    LaunchdErrorConstructionError {
        reason,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_launchd_lifecycle_error`].
#[derive(Default)]
pub struct LaunchdLifecycleErrorOverrides {
    /// Optional replacement lifecycle failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement validated error context.
    pub context: Option<LaunchdErrorContext>,
    /// Optional replacement local or preserved inner cause.
    pub cause: Option<LaunchdLifecycleErrorCause>,
    /// Optional explicit unconsumed authorization override (`Some(None)` clears authorization).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a real validated [`LaunchdLifecycleError`] infallibly via [`LaunchdLifecycleError::new`].
#[must_use]
pub fn build_launchd_lifecycle_error(
    overrides: LaunchdLifecycleErrorOverrides,
) -> LaunchdLifecycleError {
    let params = build_launchd_lifecycle_error_constructor_params(
        LaunchdLifecycleErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            context: overrides.context,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        },
    );
    let spec = match params.disposition.into_narrowing() {
        LifecycleDispositionNarrowing::PreCustody(disposition) => {
            LaunchdLifecycleErrorSpec::PreCustody {
                disposition,
                context: params.context,
                cause: params.cause,
                unconsumed_authorization: params.unconsumed_authorization,
            }
        }
        LifecycleDispositionNarrowing::AfterCustodyHandoff(disposition) => {
            LaunchdLifecycleErrorSpec::PostCustody {
                disposition,
                context: params.context,
                cause: params.cause,
            }
        }
    };
    LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams { spec })
}
