//! Reusable `test-support` builders and standalone function mock for [`super`] owned acceptance types and
//! [`super::accept_hashing_forms`].

use crate::declaration::{
    HashingInputForm, HashingMemberDeclaration, HashingStagePlanParams, build_hashing_input_form,
    build_hashing_member_declaration, build_hashing_output_form, build_hashing_stage_plan_params,
};

use super::interface::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload,
    HashingAcceptanceReturn,
};

/// Optional field overrides for [`build_hashing_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingAcceptanceDepsOverrides;

/// Builds a valid [`HashingAcceptanceDeps`] collaborator instance.
#[must_use]
pub fn build_hashing_acceptance_deps(
    _overrides: HashingAcceptanceDepsOverrides,
) -> HashingAcceptanceDeps {
    HashingAcceptanceDeps
}

/// Optional field overrides for [`build_hashing_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingAcceptanceParamsOverrides {
    /// Optional replacement [`HashingMemberDeclaration`].
    pub member_declaration: Option<HashingMemberDeclaration>,
    /// Optional replacement [`HashingStagePlanParams`].
    pub stage_params: Option<HashingStagePlanParams>,
}

/// Builds a valid [`HashingAcceptanceParams`] instance with mutually compatible `CtMerkle512_4kV1` `CommitMerkle`
/// defaults.
#[must_use]
pub fn build_hashing_acceptance_params(
    overrides: HashingAcceptanceParamsOverrides,
) -> HashingAcceptanceParams {
    HashingAcceptanceParams {
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(|| build_hashing_member_declaration(Default::default())),
        stage_params: overrides
            .stage_params
            .unwrap_or_else(|| build_hashing_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_hashing_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingAcceptancePayloadOverrides {
    /// Optional replacement [`HashingInputForm`].
    pub input_form: Option<HashingInputForm>,
}

/// Builds a valid [`HashingAcceptancePayload`] instance defaulting to `CommitMerkle` (`AsServedPlaintext`).
#[must_use]
pub fn build_hashing_acceptance_payload(
    overrides: HashingAcceptancePayloadOverrides,
) -> HashingAcceptancePayload {
    HashingAcceptancePayload {
        input_form: overrides
            .input_form
            .unwrap_or_else(|| build_hashing_input_form(Default::default())),
    }
}

/// Production-typed standalone function mock implementing [`super::HashingAcceptanceFn`].
pub fn mock_accept_hashing_forms(
    _deps: &HashingAcceptanceDeps,
    _params: HashingAcceptanceParams,
    _payload: HashingAcceptancePayload,
) -> HashingAcceptanceReturn {
    Ok(build_hashing_output_form(Default::default()))
}
