//! Reusable `test-support` owned-object overrides and builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use lifecycle_port::declaration::{
    LifecycleLockScope, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleUnitName, LifecycleUnitNameConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_unit_name,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::interface::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorConstructionError,
    SystemdLifecycleErrorConstructorParams, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorContextParams, SystemdLifecycleErrorSpec, SystemdLifecycleErrorSplit,
    SystemdLifecycleErrorVerifiedParams, SystemdLifecycleOperationContext,
    SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    SystemdUnitDiagnosticState,
};

/// Optional field overrides for [`build_systemd_supervisor_failure_params`] and [`build_systemd_supervisor_failure`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdSupervisorFailureParamsOverrides {
    /// Optional replacement supervisor failure kind.
    pub kind: Option<SystemdSupervisorFailureKind>,
    /// Optional override for `optional_unit_state` (`Some(None)` explicitly clears).
    pub optional_unit_state: Option<Option<SystemdUnitDiagnosticState>>,
    /// Optional override for `optional_exit_code` (`Some(None)` explicitly clears).
    pub optional_exit_code: Option<Option<i32>>,
}

/// Builds valid [`SystemdSupervisorFailureParams`] with deterministic defaults and overrides.
#[must_use]
pub fn build_systemd_supervisor_failure_params(
    overrides: SystemdSupervisorFailureParamsOverrides,
) -> SystemdSupervisorFailureParams {
    SystemdSupervisorFailureParams {
        kind: overrides
            .kind
            .unwrap_or(SystemdSupervisorFailureKind::SupervisorUnavailable),
        optional_unit_state: overrides
            .optional_unit_state
            .unwrap_or(Some(SystemdUnitDiagnosticState::InactiveDead)),
        optional_exit_code: overrides.optional_exit_code.unwrap_or(Some(1)),
    }
}

/// Builds a real [`SystemdSupervisorFailure`] via [`SystemdSupervisorFailure::new`].
#[must_use]
pub fn build_systemd_supervisor_failure(
    overrides: SystemdSupervisorFailureParamsOverrides,
) -> SystemdSupervisorFailure {
    SystemdSupervisorFailure::new(build_systemd_supervisor_failure_params(overrides))
}

/// Optional field overrides for [`build_systemd_lifecycle_error_context_params`] and [`build_systemd_lifecycle_error_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdLifecycleErrorContextParamsOverrides {
    /// Optional replacement operation context.
    pub operation_context: Option<SystemdLifecycleOperationContext>,
    /// Optional override for `optional_privilege_scope` (`Some(None)` explicitly clears).
    pub optional_privilege_scope: Option<Option<LifecyclePrivilegeScope>>,
    /// Optional override for `optional_lock_scope` (`Some(None)` explicitly clears).
    pub optional_lock_scope: Option<Option<LifecycleLockScope>>,
    /// Optional override for `optional_unit_name` (`Some(None)` explicitly clears).
    pub optional_unit_name: Option<Option<LifecycleUnitName>>,
}

/// Builds valid [`SystemdLifecycleErrorContextParams`] composing idempotency-key, fencing-token, and unit-name builders.
#[must_use]
pub fn build_systemd_lifecycle_error_context_params(
    overrides: SystemdLifecycleErrorContextParamsOverrides,
) -> SystemdLifecycleErrorContextParams {
    let operation_context = overrides.operation_context.unwrap_or_else(|| {
        SystemdLifecycleOperationContext::KeyedMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            idempotency_key: build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            optional_fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            )),
        }
    });
    let optional_unit_name = overrides.optional_unit_name.unwrap_or_else(|| {
        Some(build_lifecycle_unit_name(
            LifecycleUnitNameConstructorParamsOverrides::default(),
        ))
    });
    SystemdLifecycleErrorContextParams {
        operation_context,
        optional_privilege_scope: overrides
            .optional_privilege_scope
            .unwrap_or(Some(LifecyclePrivilegeScope::UserPersistent)),
        optional_lock_scope: overrides
            .optional_lock_scope
            .unwrap_or(Some(LifecycleLockScope::UserPrincipalSingleInstance)),
        optional_unit_name,
    }
}

/// Builds a real [`SystemdLifecycleErrorContext`] via [`SystemdLifecycleErrorContext::new`].
#[must_use]
pub fn build_systemd_lifecycle_error_context(
    overrides: SystemdLifecycleErrorContextParamsOverrides,
) -> SystemdLifecycleErrorContext {
    SystemdLifecycleErrorContext::new(build_systemd_lifecycle_error_context_params(overrides))
}

/// Optional field overrides for [`build_systemd_lifecycle_error_verified_params`].
#[derive(Debug, Default)]
pub struct SystemdLifecycleErrorVerifiedParamsOverrides {
    /// Optional replacement compile-time-verified error specification.
    pub spec: Option<SystemdLifecycleErrorSpec>,
}

/// Builds valid [`SystemdLifecycleErrorVerifiedParams`] defaulting to a pre-custody supervisor failure with an unconsumed single-use authorization.
#[must_use]
pub fn build_systemd_lifecycle_error_verified_params(
    overrides: SystemdLifecycleErrorVerifiedParamsOverrides,
) -> SystemdLifecycleErrorVerifiedParams {
    let spec = overrides
        .spec
        .unwrap_or_else(|| SystemdLifecycleErrorSpec::PreCustody {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            context: build_systemd_lifecycle_error_context(
                SystemdLifecycleErrorContextParamsOverrides::default(),
            ),
            cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
                SystemdSupervisorFailureParamsOverrides::default(),
            )),
            unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
        });
    SystemdLifecycleErrorVerifiedParams { spec }
}

/// Optional field overrides for [`build_systemd_lifecycle_error_constructor_params`] and [`build_systemd_lifecycle_error`].
#[derive(Default)]
pub struct SystemdLifecycleErrorConstructorParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<LifecycleDisposition>,
    /// Optional replacement adapter error context.
    pub context: Option<SystemdLifecycleErrorContext>,
    /// Optional replacement owned error cause.
    pub cause: Option<SystemdLifecycleErrorCause>,
    /// Optional override for `unconsumed_authorization` (`Some(None)` explicitly clears; defaults to `Some(_)` when disposition admits pre-custody recovery and `None` otherwise).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds valid [`SystemdLifecycleErrorConstructorParams`] aligning default `unconsumed_authorization` presence with whether `disposition` admits pre-custody recovery.
#[must_use]
pub fn build_systemd_lifecycle_error_constructor_params(
    overrides: SystemdLifecycleErrorConstructorParamsOverrides,
) -> SystemdLifecycleErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(LifecycleDisposition::PreEffectFailure);
    let context =
        overrides.context.unwrap_or_else(|| {
            build_systemd_lifecycle_error_context(
                SystemdLifecycleErrorContextParamsOverrides::default(),
            )
        });
    let cause = overrides.cause.unwrap_or_else(|| {
        SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        ))
    });
    let unconsumed_authorization = match overrides.unconsumed_authorization {
        Some(explicit) => explicit,
        None => {
            if disposition.admits_single_use_recovery() {
                Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }
        }
    };
    SystemdLifecycleErrorConstructorParams {
        disposition,
        context,
        cause,
        unconsumed_authorization,
    }
}

/// Builds a real validated [`SystemdLifecycleError`] through [`SystemdLifecycleError::try_new`] (falling back to [`SystemdLifecycleError::new`] if an explicit override paired a post-custody disposition with an authorization).
#[must_use]
pub fn build_systemd_lifecycle_error(
    overrides: SystemdLifecycleErrorConstructorParamsOverrides,
) -> SystemdLifecycleError {
    let params = build_systemd_lifecycle_error_constructor_params(overrides);
    match SystemdLifecycleError::try_new(params) {
        Ok(error) => error,
        Err(rejected) => {
            let disposition = rejected.disposition();
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition,
                    context: build_systemd_lifecycle_error_context(
                        SystemdLifecycleErrorContextParamsOverrides::default(),
                    ),
                    cause: SystemdLifecycleErrorCause::Supervisor(
                        build_systemd_supervisor_failure(
                            SystemdSupervisorFailureParamsOverrides::default(),
                        ),
                    ),
                },
            })
        }
    }
}

/// Optional field overrides for [`build_systemd_lifecycle_error_split`].
#[derive(Default)]
pub struct SystemdLifecycleErrorSplitOverrides {
    /// Optional replacement error without authorization.
    pub error_without_authorization: Option<SystemdLifecycleError>,
    /// Optional override for `unconsumed_authorization` (`Some(None)` explicitly clears).
    pub unconsumed_authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a real [`SystemdLifecycleErrorSplit`] value.
#[must_use]
pub fn build_systemd_lifecycle_error_split(
    overrides: SystemdLifecycleErrorSplitOverrides,
) -> SystemdLifecycleErrorSplit {
    let error_without_authorization = overrides.error_without_authorization.unwrap_or_else(|| {
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(None),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        })
    });
    let unconsumed_authorization = match overrides.unconsumed_authorization {
        Some(explicit) => explicit,
        None => Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )),
    };
    SystemdLifecycleErrorSplit {
        error_without_authorization,
        unconsumed_authorization,
    }
}

/// Optional field overrides for [`build_systemd_lifecycle_error_construction_error`].
#[derive(Default)]
pub struct SystemdLifecycleErrorConstructionErrorOverrides {
    /// Optional replacement post-custody disposition.
    pub disposition: Option<LifecyclePostCustodyDisposition>,
    /// Optional replacement unconsumed single-use authorization returned on refusal.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Builds a real [`SystemdLifecycleErrorConstructionError`] by exercising [`SystemdLifecycleError::try_new`] with a post-custody disposition and an unconsumed single-use authorization.
#[must_use]
pub fn build_systemd_lifecycle_error_construction_error(
    overrides: SystemdLifecycleErrorConstructionErrorOverrides,
) -> SystemdLifecycleErrorConstructionError {
    let disposition = overrides
        .disposition
        .unwrap_or(LifecyclePostCustodyDisposition::AmbiguousInFlight);
    let unconsumed_authorization = overrides.unconsumed_authorization.unwrap_or_else(|| {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )
    });
    let params = SystemdLifecycleErrorConstructorParams {
        disposition: disposition.into_disposition(),
        context: build_systemd_lifecycle_error_context(
            SystemdLifecycleErrorContextParamsOverrides::default(),
        ),
        cause: SystemdLifecycleErrorCause::Supervisor(build_systemd_supervisor_failure(
            SystemdSupervisorFailureParamsOverrides::default(),
        )),
        unconsumed_authorization: Some(unconsumed_authorization),
    };
    match SystemdLifecycleError::try_new(params) {
        Err(construction_error) => construction_error,
        Ok(_) => SystemdLifecycleErrorConstructionError {
            disposition,
            unconsumed_authorization: build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ),
        },
    }
}
