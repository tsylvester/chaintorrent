//! Reusable `test-support` builders and function mock for [`super`].

use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostInputForm,
    SeedHostInputFormOverrides, SeedHostOutputFormOverrides, SeedHostPlanParams,
    SeedHostPlanParamsOverrides, build_seed_host_declaration, build_seed_host_input_form,
    build_seed_host_output_form, build_seed_host_plan_params,
};

use super::interface::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload,
    SeedHostAcceptanceReturn,
};

/// Fieldless overrides bundle for [`build_seed_host_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostAcceptanceDepsOverrides;

/// Builds a valid [`SeedHostAcceptanceDeps`].
#[must_use]
pub const fn build_seed_host_acceptance_deps(
    overrides: SeedHostAcceptanceDepsOverrides,
) -> SeedHostAcceptanceDeps {
    let _ = overrides;
    SeedHostAcceptanceDeps
}

/// Optional field overrides for [`build_seed_host_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostAcceptanceParamsOverrides {
    /// Optional replacement [`SeedHostDeclaration`].
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement [`SeedHostPlanParams`].
    pub plan_params: Option<SeedHostPlanParams>,
}

/// Builds a valid [`SeedHostAcceptanceParams`] delegating defaults to [`build_seed_host_declaration`] and [`build_seed_host_plan_params`].
#[must_use]
pub fn build_seed_host_acceptance_params(
    overrides: SeedHostAcceptanceParamsOverrides,
) -> SeedHostAcceptanceParams {
    SeedHostAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_seed_host_plan_params(SeedHostPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_seed_host_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeedHostAcceptancePayloadOverrides {
    /// Optional replacement [`SeedHostInputForm`].
    pub input_form: Option<SeedHostInputForm>,
}

/// Builds a valid [`SeedHostAcceptancePayload`] delegating its default to [`build_seed_host_input_form`].
#[must_use]
pub fn build_seed_host_acceptance_payload(
    overrides: SeedHostAcceptancePayloadOverrides,
) -> SeedHostAcceptancePayload {
    SeedHostAcceptancePayload {
        input_form: overrides
            .input_form
            .unwrap_or_else(|| build_seed_host_input_form(SeedHostInputFormOverrides::default())),
    }
}

/// Production-typed function mock conforming to [`super::AcceptSeedHostFn`].
pub fn mock_accept_seed_host(
    _deps: &SeedHostAcceptanceDeps,
    _params: SeedHostAcceptanceParams,
    _payload: SeedHostAcceptancePayload,
) -> SeedHostAcceptanceReturn {
    Ok(build_seed_host_output_form(
        SeedHostOutputFormOverrides::default(),
    ))
}
