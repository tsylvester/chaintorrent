//! Reusable `test-support` owned-object builders (`*Overrides` and `build_*`) for [`super`] with zero panics or production `Default` bounds.

use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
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
    WindowsServiceErrorCause, WindowsServiceErrorConstructionReason, WindowsServiceLifecycleError,
    WindowsServiceLifecycleErrorConstructionError, WindowsServiceLifecycleErrorConstructionParts,
    WindowsServiceLifecycleErrorConstructorParams, WindowsServiceLifecycleErrorSpec,
    WindowsServiceLifecycleErrorSplit, WindowsServiceLifecycleErrorVerifiedParams,
    WindowsServiceSupervisorFailureKind,
};
use super::{map_filesystem_disposition, map_idempotency_store_disposition};

/// Optional field overrides for [`build_windows_service_lifecycle_error_verified_params`].
#[derive(Debug, Default)]
pub struct WindowsServiceLifecycleErrorVerifiedParamsOverrides {
    /// Optional replacement verified [`WindowsServiceLifecycleErrorSpec`].
    pub spec: Option<WindowsServiceLifecycleErrorSpec>,
}

/// Builds valid [`WindowsServiceLifecycleErrorVerifiedParams`] defaulting to a pre-custody Windows SCM failure carrying an unconsumed single-use authorization.
#[must_use]
pub fn build_windows_service_lifecycle_error_verified_params(
    overrides: WindowsServiceLifecycleErrorVerifiedParamsOverrides,
) -> WindowsServiceLifecycleErrorVerifiedParams {
    WindowsServiceLifecycleErrorVerifiedParams {
        spec: overrides.spec.unwrap_or_else(|| {
            WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
                operation: LifecycleOperationKind::StartService,
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                failure_kind: WindowsServiceSupervisorFailureKind::ScmAccessDenied,
                win32_status_code: Some(5),
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )),
            }
        }),
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_error_constructor_params`].
#[derive(Default)]
pub struct WindowsServiceLifecycleErrorConstructorParamsOverrides {
    /// Optional replacement [`LifecycleOperationKind`].
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement [`LifecycleDisposition`] (aligns automatically with inner `cause` when omitted).
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement [`WindowsServiceErrorCause`].
    pub cause: Option<WindowsServiceErrorCause>,
    /// Optional explicit replacement for `unconsumed_authorization` (`Some(None)` clears; `None` aligns with pre-custody vs post-custody disposition).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`WindowsServiceLifecycleErrorConstructorParams`] aligning unspecified `disposition` with inner error causes and unspecified `unconsumed_authorization` with pre-custody dispositions.
#[must_use]
pub fn build_windows_service_lifecycle_error_constructor_params(
    overrides: WindowsServiceLifecycleErrorConstructorParamsOverrides,
) -> WindowsServiceLifecycleErrorConstructorParams {
    let cause = overrides
        .cause
        .unwrap_or(WindowsServiceErrorCause::Supervisor {
            failure_kind: WindowsServiceSupervisorFailureKind::ScmAccessDenied,
            win32_status_code: Some(5),
        });
    let disposition = overrides.disposition.unwrap_or_else(|| match &cause {
        WindowsServiceErrorCause::Supervisor { .. } => LifecycleDisposition::PreEffectFailure,
        WindowsServiceErrorCause::Filesystem(source) => {
            map_filesystem_disposition(source.disposition())
        }
        WindowsServiceErrorCause::IdempotencyStore(source) => {
            map_idempotency_store_disposition(source.disposition())
        }
    });
    let unconsumed_authorization =
        overrides
            .unconsumed_authorization
            .unwrap_or_else(|| match disposition.into_narrowing() {
                LifecycleDispositionNarrowing::PreCustody(_) => {
                    Some(build_single_use_lifecycle_authorization_product(
                        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                    ))
                }
                LifecycleDispositionNarrowing::AfterCustodyHandoff(_) => None,
            });
    WindowsServiceLifecycleErrorConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::StartService),
        disposition,
        cause,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_error`].
#[derive(Default)]
pub struct WindowsServiceLifecycleErrorOverrides {
    /// Optional replacement [`LifecycleOperationKind`].
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement [`LifecycleDisposition`].
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement [`WindowsServiceErrorCause`].
    pub cause: Option<WindowsServiceErrorCause>,
    /// Optional explicit replacement for `unconsumed_authorization`.
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a real validated [`WindowsServiceLifecycleError`] through [`WindowsServiceLifecycleError::try_new`].
#[must_use]
pub fn build_windows_service_lifecycle_error(
    overrides: WindowsServiceLifecycleErrorOverrides,
) -> WindowsServiceLifecycleError {
    let operation = overrides
        .operation
        .unwrap_or(LifecycleOperationKind::StartService);
    let params = build_windows_service_lifecycle_error_constructor_params(
        WindowsServiceLifecycleErrorConstructorParamsOverrides {
            operation: Some(operation),
            disposition: overrides.disposition,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        },
    );
    match WindowsServiceLifecycleError::try_new(params) {
        Ok(error) => error,
        Err(refused) => {
            let parts = refused.into_parts();
            match parts.cause {
                WindowsServiceErrorCause::Supervisor {
                    failure_kind,
                    win32_status_code,
                } => {
                    WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                        spec: WindowsServiceLifecycleErrorSpec::PostCustodySupervisor {
                            operation,
                            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            failure_kind,
                            win32_status_code,
                        },
                    })
                }
                WindowsServiceErrorCause::Filesystem(source) => {
                    WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                        spec: WindowsServiceLifecycleErrorSpec::InnerFilesystem {
                            operation,
                            source,
                        },
                    })
                }
                WindowsServiceErrorCause::IdempotencyStore(source) => {
                    WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                        spec: WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore {
                            operation,
                            source,
                        },
                    })
                }
            }
        }
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_error_split`].
#[derive(Default)]
pub struct WindowsServiceLifecycleErrorSplitOverrides {
    /// Optional replacement outer [`WindowsServiceLifecycleError`] (normalized via `split_unconsumed_authorization` so `error_without_authorization` carries `None`).
    pub error_without_authorization: Option<WindowsServiceLifecycleError>,
    /// Optional explicit replacement for extracted `unconsumed_authorization`.
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a valid [`WindowsServiceLifecycleErrorSplit`] defaulting to an extracted single-use authorization alongside an authorization-free outer error.
#[must_use]
pub fn build_windows_service_lifecycle_error_split(
    overrides: WindowsServiceLifecycleErrorSplitOverrides,
) -> WindowsServiceLifecycleErrorSplit {
    let base_split = overrides
        .error_without_authorization
        .unwrap_or_else(|| {
            build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides::default())
        })
        .split_unconsumed_authorization();
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        base_split.unconsumed_authorization.or_else(|| {
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))
        })
    });
    WindowsServiceLifecycleErrorSplit {
        error_without_authorization: base_split.error_without_authorization,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_error_construction_parts`].
#[derive(Default)]
pub struct WindowsServiceLifecycleErrorConstructionPartsOverrides {
    /// Optional replacement [`WindowsServiceErrorConstructionReason`].
    pub reason: Option<WindowsServiceErrorConstructionReason>,
    /// Optional replacement [`WindowsServiceErrorCause`].
    pub cause: Option<WindowsServiceErrorCause>,
    /// Optional explicit replacement for `unconsumed_authorization`.
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`WindowsServiceLifecycleErrorConstructionParts`] composing real inner family errors when matching mismatch reasons.
#[must_use]
pub fn build_windows_service_lifecycle_error_construction_parts(
    overrides: WindowsServiceLifecycleErrorConstructionPartsOverrides,
) -> WindowsServiceLifecycleErrorConstructionParts {
    let reason = overrides.reason.unwrap_or(
        WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
        },
    );
    let cause = overrides.cause.unwrap_or_else(|| match reason {
        WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden { .. } => {
            WindowsServiceErrorCause::Supervisor {
                failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
                win32_status_code: Some(1053),
            }
        }
        WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
            expected,
            ..
        } => {
            let fs_disposition = match expected {
                LifecycleDisposition::ValueRefusal => FilesystemDisposition::ValueRefusal,
                LifecycleDisposition::PreEffectFailure => FilesystemDisposition::PreEffectFailure,
                LifecycleDisposition::SettledPostEffectFailure => {
                    FilesystemDisposition::SettledPostEffectFailure
                }
                LifecycleDisposition::AmbiguousInFlightFailure => {
                    FilesystemDisposition::AmbiguousInFlightFailure
                }
            };
            WindowsServiceErrorCause::Filesystem(Box::new(build_filesystem_error(
                FilesystemErrorOverrides {
                    disposition: Some(fs_disposition),
                    ..Default::default()
                },
            )))
        }
        WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
            expected,
            ..
        } => {
            let store_disposition = match expected {
                LifecycleDisposition::ValueRefusal => IdempotencyStoreDisposition::ValueRefusal,
                LifecycleDisposition::PreEffectFailure => {
                    IdempotencyStoreDisposition::PreEffectFailure
                }
                LifecycleDisposition::SettledPostEffectFailure => {
                    IdempotencyStoreDisposition::SettledPostEffectFailure
                }
                LifecycleDisposition::AmbiguousInFlightFailure => {
                    IdempotencyStoreDisposition::AmbiguousInFlightFailure
                }
            };
            WindowsServiceErrorCause::IdempotencyStore(Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(store_disposition),
                    ..Default::default()
                },
            )))
        }
    });
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        ))
    });
    WindowsServiceLifecycleErrorConstructionParts {
        reason,
        cause,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_error_construction_error`].
#[derive(Default)]
pub struct WindowsServiceLifecycleErrorConstructionErrorOverrides {
    /// Optional replacement [`WindowsServiceErrorConstructionReason`].
    pub reason: Option<WindowsServiceErrorConstructionReason>,
    /// Optional replacement [`WindowsServiceErrorCause`].
    pub cause: Option<WindowsServiceErrorCause>,
    /// Optional explicit replacement for `unconsumed_authorization`.
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a real [`WindowsServiceLifecycleErrorConstructionError`] by driving [`WindowsServiceLifecycleError::try_new`] across the requested invariant violation.
#[must_use]
pub fn build_windows_service_lifecycle_error_construction_error(
    overrides: WindowsServiceLifecycleErrorConstructionErrorOverrides,
) -> WindowsServiceLifecycleErrorConstructionError {
    let parts = build_windows_service_lifecycle_error_construction_parts(
        WindowsServiceLifecycleErrorConstructionPartsOverrides {
            reason: overrides.reason,
            cause: overrides.cause,
            unconsumed_authorization: overrides.unconsumed_authorization,
        },
    );
    let reason = parts.reason;
    let offending_disposition = match reason {
        WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
            disposition,
        } => disposition.into_disposition(),
        WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
            actual,
            ..
        }
        | WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
            actual,
            ..
        } => actual,
    };
    match WindowsServiceLifecycleError::try_new(WindowsServiceLifecycleErrorConstructorParams {
        operation: LifecycleOperationKind::InstallService,
        disposition: offending_disposition,
        cause: parts.cause,
        unconsumed_authorization: parts.unconsumed_authorization,
    }) {
        Err(construction_error) => construction_error,
        Ok(valid_error) => WindowsServiceLifecycleErrorConstructionError {
            reason,
            cause: valid_error.cause,
            unconsumed_authorization: valid_error.unconsumed_authorization,
        },
    }
}
