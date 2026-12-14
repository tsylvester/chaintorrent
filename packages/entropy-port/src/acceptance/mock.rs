//! Reusable `test-support` builders and standalone function mock for [`super`].

use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyInputForms,
    EntropyInputFormsOverrides, EntropyOutputFormsOverrides, EntropyPlanParams,
    EntropyPlanParamsOverrides, build_entropy_declaration, build_entropy_input_forms,
    build_entropy_output_forms, build_entropy_plan_params,
};

use super::interface::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload,
    EntropyAcceptanceReturn,
};

/// Optional field overrides for [`build_entropy_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyAcceptanceDepsOverrides {}

/// Builds a fieldless [`EntropyAcceptanceDeps`] collaborator slot.
pub fn build_entropy_acceptance_deps(
    _overrides: EntropyAcceptanceDepsOverrides,
) -> EntropyAcceptanceDeps {
    EntropyAcceptanceDeps
}

/// Optional field overrides for [`build_entropy_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyAcceptanceParamsOverrides {
    /// Optional replacement member declaration.
    pub declaration: Option<EntropyDeclaration>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<EntropyPlanParams>,
}

/// Builds a valid [`EntropyAcceptanceParams`] defaulting to [`crate::declaration::EntropyIdentifier::Os`] (`1..=4096`) and `32` bytes.
pub fn build_entropy_acceptance_params(
    overrides: EntropyAcceptanceParamsOverrides,
) -> EntropyAcceptanceParams {
    EntropyAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
        }),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_entropy_plan_params(EntropyPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_entropy_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyAcceptancePayloadOverrides {
    /// Optional replacement projected input slot form descriptors.
    pub input_forms: Option<EntropyInputForms>,
}

/// Builds a valid [`EntropyAcceptancePayload`] defaulting to `FreshDraw { draw_byte_length: 32 }`.
pub fn build_entropy_acceptance_payload(
    overrides: EntropyAcceptancePayloadOverrides,
) -> EntropyAcceptancePayload {
    EntropyAcceptancePayload {
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_entropy_input_forms(EntropyInputFormsOverrides::default())),
    }
}

/// Standalone function mock matching [`super::EntropyAcceptanceFn`] and returning built default [`crate::declaration::EntropyOutputForms`].
pub fn mock_accept_entropy(
    _deps: &EntropyAcceptanceDeps,
    _params: EntropyAcceptanceParams,
    _payload: EntropyAcceptancePayload,
) -> EntropyAcceptanceReturn {
    Ok(build_entropy_output_forms(
        EntropyOutputFormsOverrides::default(),
    ))
}
