//! Reusable `test-support` builders (`*Overrides` and `build_*`) and production-typed standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    PlatformPathsInputForms, PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
    build_platform_paths_input_forms, build_platform_paths_member_declaration,
    build_platform_paths_output_forms, build_platform_paths_plan_parameters,
};

use super::interface::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    PlatformPathsAcceptanceReturn,
};

/// Optional field overrides for [`build_platform_paths_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`PlatformPathsAcceptanceDeps`] instance.
#[must_use]
pub const fn build_platform_paths_acceptance_deps(
    overrides: PlatformPathsAcceptanceDepsOverrides,
) -> PlatformPathsAcceptanceDeps {
    let PlatformPathsAcceptanceDepsOverrides {} = overrides;
    PlatformPathsAcceptanceDeps {}
}

/// Optional field overrides for [`build_platform_paths_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptanceParamsOverrides {
    /// Optional replacement [`PlatformPathsMemberDeclaration`].
    pub declaration: Option<PlatformPathsMemberDeclaration>,
    /// Optional replacement [`PlatformPathsPlanParameters`].
    pub plan_parameters: Option<PlatformPathsPlanParameters>,
}

/// Builds a valid [`PlatformPathsAcceptanceParams`] composing mutually compatible defaults from [`crate::declaration`] builders.
#[must_use]
pub fn build_platform_paths_acceptance_params(
    overrides: PlatformPathsAcceptanceParamsOverrides,
) -> PlatformPathsAcceptanceParams {
    PlatformPathsAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_platform_paths_member_declaration(Default::default())),
        plan_parameters: overrides
            .plan_parameters
            .unwrap_or_else(|| build_platform_paths_plan_parameters(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptancePayloadOverrides {
    /// Optional replacement [`ExecutionIdempotencyScopeKind`].
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement [`PlatformPathsInputForms`].
    pub input_forms: Option<PlatformPathsInputForms>,
}

/// Builds a valid [`PlatformPathsAcceptancePayload`] defaulting to [`ExecutionIdempotencyScopeKind::StageExecution`] and matching [`PlatformPathsInputForms`] so built defaults succeed under [`super::accept_platform_paths`].
#[must_use]
pub fn build_platform_paths_acceptance_payload(
    overrides: PlatformPathsAcceptancePayloadOverrides,
) -> PlatformPathsAcceptancePayload {
    PlatformPathsAcceptancePayload {
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_platform_paths_input_forms(Default::default())),
    }
}

/// Production-typed standalone function mock satisfying [`super::PlatformPathsAcceptanceFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_accept_platform_paths(
    _deps: &PlatformPathsAcceptanceDeps,
    _params: PlatformPathsAcceptanceParams,
    _payload: PlatformPathsAcceptancePayload,
) -> PlatformPathsAcceptanceReturn {
    Ok(build_platform_paths_output_forms(Default::default()))
}
