//! Reusable `test-support` `*Overrides` structs and owned-object `build_*` builders for [`super`].

use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LifecycleOperationKind, SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleDispositionNarrowing, LifecyclePostCustodyDisposition,
    LifecyclePreCustodyDisposition,
};

use super::interface::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionError,
    ScheduledTaskErrorConstructionErrorParts, ScheduledTaskErrorConstructorParams,
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskLifecycleError,
    ScheduledTaskLifecycleErrorParts, ScheduledTaskLifecycleErrorSplit,
    ScheduledTaskSupervisorFailureKind,
};

fn default_unconsumed_authorization() -> SingleUseLifecycleAuthorizationProduct {
    build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    )
}

fn admits_default_unconsumed_authorization(disposition: LifecycleDisposition) -> bool {
    match disposition.into_narrowing() {
        LifecycleDispositionNarrowing::PreCustody(_) => true,
        LifecycleDispositionNarrowing::AfterCustodyHandoff(_) => false,
    }
}

/// Optional field overrides for [`build_scheduled_task_error_verified_params`].
#[derive(Debug, Default)]
pub struct ScheduledTaskErrorVerifiedParamsOverrides {
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement compile-time-verified error specification.
    pub spec: Option<ScheduledTaskErrorSpec>,
}

/// Builds valid [`ScheduledTaskErrorVerifiedParams`] defaulting to a pre-custody inner `filesystem-port` failure carrying an unconsumed single-use authorization.
#[must_use]
pub fn build_scheduled_task_error_verified_params(
    overrides: ScheduledTaskErrorVerifiedParamsOverrides,
) -> ScheduledTaskErrorVerifiedParams {
    ScheduledTaskErrorVerifiedParams {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::InstallService),
        spec: overrides
            .spec
            .unwrap_or_else(|| ScheduledTaskErrorSpec::PreCustodyFilesystem {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                error: Box::new(build_filesystem_error(FilesystemErrorOverrides::default())),
                unconsumed_authorization: Some(default_unconsumed_authorization()),
            }),
    }
}

/// Optional field overrides for [`build_scheduled_task_error_constructor_params`] and [`build_scheduled_task_lifecycle_error`].
#[derive(Debug, Default)]
pub struct ScheduledTaskErrorConstructorParamsOverrides {
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement lifecycle failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement closed member error cause.
    pub cause: Option<ScheduledTaskErrorCause>,
    /// Optional explicit replacement for unconsumed single-use authorization (`Some(None)` forces `None`, `None` aligns with `disposition`).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`ScheduledTaskErrorConstructorParams`], aligning default `unconsumed_authorization` presence with whether `disposition` admits pre-custody recovery unless explicitly overridden.
#[must_use]
pub fn build_scheduled_task_error_constructor_params(
    overrides: ScheduledTaskErrorConstructorParamsOverrides,
) -> ScheduledTaskErrorConstructorParams {
    let operation = overrides
        .operation
        .unwrap_or(LifecycleOperationKind::InstallService);
    let disposition = overrides
        .disposition
        .unwrap_or(LifecycleDisposition::PreEffectFailure);
    let cause = overrides
        .cause
        .unwrap_or(ScheduledTaskErrorCause::Supervisor {
            failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
        });
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        if admits_default_unconsumed_authorization(disposition) {
            Some(default_unconsumed_authorization())
        } else {
            None
        }
    });
    ScheduledTaskErrorConstructorParams {
        operation,
        disposition,
        cause,
        unconsumed_authorization,
    }
}

/// Builds a real validated [`ScheduledTaskLifecycleError`] through [`ScheduledTaskLifecycleError::try_new`].
#[must_use]
pub fn build_scheduled_task_lifecycle_error(
    overrides: ScheduledTaskErrorConstructorParamsOverrides,
) -> ScheduledTaskLifecycleError {
    let params = build_scheduled_task_error_constructor_params(overrides);
    match ScheduledTaskLifecycleError::try_new(params) {
        Ok(error) => error,
        Err(rejected) => {
            let parts = rejected.into_parts();
            ScheduledTaskLifecycleError {
                operation: parts.operation,
                disposition: parts.post_custody_disposition.into_disposition(),
                cause: parts.cause,
                unconsumed_authorization: None,
            }
        }
    }
}

/// Optional field overrides for [`build_scheduled_task_lifecycle_error_parts`].
#[derive(Debug, Default)]
pub struct ScheduledTaskLifecycleErrorPartsOverrides {
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement lifecycle failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement closed member error cause.
    pub cause: Option<ScheduledTaskErrorCause>,
    /// Optional explicit replacement for unconsumed single-use authorization (`Some(None)` forces `None`, `None` aligns with `disposition`).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`ScheduledTaskLifecycleErrorParts`], aligning default `unconsumed_authorization` presence with whether `disposition` admits pre-custody recovery unless explicitly overridden.
#[must_use]
pub fn build_scheduled_task_lifecycle_error_parts(
    overrides: ScheduledTaskLifecycleErrorPartsOverrides,
) -> ScheduledTaskLifecycleErrorParts {
    let params = build_scheduled_task_error_constructor_params(
        ScheduledTaskErrorConstructorParamsOverrides {
            operation: overrides.operation,
            disposition: overrides.disposition,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        },
    );
    ScheduledTaskLifecycleErrorParts {
        operation: params.operation,
        disposition: params.disposition,
        cause: params.cause,
        unconsumed_authorization: params.unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_scheduled_task_lifecycle_error_split`].
#[derive(Debug, Default)]
pub struct ScheduledTaskLifecycleErrorSplitOverrides {
    /// Optional replacement [`ScheduledTaskLifecycleError`] (normalized via `split_unconsumed_authorization` so `error_without_authorization` carries no authorization).
    pub error_without_authorization: Option<ScheduledTaskLifecycleError>,
    /// Optional explicit replacement for extracted unconsumed single-use authorization.
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a valid [`ScheduledTaskLifecycleErrorSplit`] defaulting to a pre-custody error paired with an extracted unconsumed single-use authorization.
#[must_use]
pub fn build_scheduled_task_lifecycle_error_split(
    overrides: ScheduledTaskLifecycleErrorSplitOverrides,
) -> ScheduledTaskLifecycleErrorSplit {
    let base_split = overrides
        .error_without_authorization
        .unwrap_or_else(|| {
            build_scheduled_task_lifecycle_error(
                ScheduledTaskErrorConstructorParamsOverrides::default(),
            )
        })
        .split_unconsumed_authorization();
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        base_split
            .unconsumed_authorization
            .or_else(|| Some(default_unconsumed_authorization()))
    });
    ScheduledTaskLifecycleErrorSplit {
        error_without_authorization: base_split.error_without_authorization,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_scheduled_task_error_construction_error_parts`] and [`build_scheduled_task_error_construction_error`].
#[derive(Debug, Default)]
pub struct ScheduledTaskErrorConstructionErrorPartsOverrides {
    /// Optional replacement post-custody disposition that refused single-use attachment.
    pub post_custody_disposition: Option<LifecyclePostCustodyDisposition>,
    /// Optional replacement lifecycle operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement closed member error cause (defaults to a preserved inner `IdempotencyStoreError`).
    pub cause: Option<ScheduledTaskErrorCause>,
    /// Optional replacement unconsumed single-use lifecycle authorization product.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Builds valid [`ScheduledTaskErrorConstructionErrorParts`] defaulting to an `AmbiguousInFlight` disposition paired with a preserved inner `IdempotencyStoreError` and an unconsumed single-use authorization.
#[must_use]
pub fn build_scheduled_task_error_construction_error_parts(
    overrides: ScheduledTaskErrorConstructionErrorPartsOverrides,
) -> ScheduledTaskErrorConstructionErrorParts {
    ScheduledTaskErrorConstructionErrorParts {
        post_custody_disposition: overrides
            .post_custody_disposition
            .unwrap_or(LifecyclePostCustodyDisposition::AmbiguousInFlight),
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::StartService),
        cause: overrides.cause.unwrap_or_else(|| {
            ScheduledTaskErrorCause::IdempotencyStore(Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )))
        }),
        unconsumed_authorization: overrides
            .unconsumed_authorization
            .unwrap_or_else(default_unconsumed_authorization),
    }
}

/// Builds a real [`ScheduledTaskErrorConstructionError`] by driving [`ScheduledTaskLifecycleError::try_new`] across the requested post-custody disposition.
#[must_use]
pub fn build_scheduled_task_error_construction_error(
    overrides: ScheduledTaskErrorConstructionErrorPartsOverrides,
) -> ScheduledTaskErrorConstructionError {
    let parts = build_scheduled_task_error_construction_error_parts(overrides);
    let post_custody_disposition = parts.post_custody_disposition;
    match ScheduledTaskLifecycleError::try_new(ScheduledTaskErrorConstructorParams {
        operation: parts.operation,
        disposition: post_custody_disposition.into_disposition(),
        cause: parts.cause,
        unconsumed_authorization: Some(parts.unconsumed_authorization),
    }) {
        Err(construction_error) => construction_error,
        Ok(unexpected) => {
            let unexpected_parts = unexpected.into_parts();
            ScheduledTaskErrorConstructionError {
                post_custody_disposition,
                operation: unexpected_parts.operation,
                cause: unexpected_parts.cause,
                unconsumed_authorization: unexpected_parts
                    .unconsumed_authorization
                    .unwrap_or_else(default_unconsumed_authorization),
            }
        }
    }
}
