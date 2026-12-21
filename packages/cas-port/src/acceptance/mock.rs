//! Reusable `test-support` owned-object builders (`*Overrides` and `build_*`) and production-typed standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    CasInputSlotForms, CasMemberDeclaration, CasStagePlanParams, build_cas_input_slot_forms,
    build_cas_member_declaration, build_cas_output_slot_forms, build_cas_stage_plan_params,
};

use super::interface::{
    CasAcceptanceDeps, CasAcceptanceFn, CasAcceptanceParams, CasAcceptancePayload,
    CasAcceptanceReturn,
};

/// Optional field overrides for [`build_cas_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`CasAcceptanceDeps`] instance holding zero collaborator handles.
#[must_use]
pub const fn build_cas_acceptance_deps(overrides: CasAcceptanceDepsOverrides) -> CasAcceptanceDeps {
    let CasAcceptanceDepsOverrides {} = overrides;
    CasAcceptanceDeps {}
}

/// Optional field overrides for [`build_cas_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptanceParamsOverrides {
    /// Optional replacement [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
    /// Optional replacement [`CasStagePlanParams`].
    pub plan_params: Option<CasStagePlanParams>,
}

/// Builds a valid [`CasAcceptanceParams`] pairing compatible `CommitArtifact` member declaration and stage plan defaults from [`crate::declaration`].
#[must_use]
pub fn build_cas_acceptance_params(overrides: CasAcceptanceParamsOverrides) -> CasAcceptanceParams {
    CasAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptancePayloadOverrides {
    /// Optional replacement [`CasInputSlotForms`].
    pub input_forms: Option<CasInputSlotForms>,
    /// Optional replacement `Option<IdempotencyScopeKind>` (`None` preserves default `Some(StageExecution)`).
    pub requested_execution_scope: Option<Option<IdempotencyScopeKind>>,
}

/// Builds a valid [`CasAcceptancePayload`] aligned with [`build_cas_acceptance_params`] defaults for a `CommitArtifact` request.
#[must_use]
pub fn build_cas_acceptance_payload(
    overrides: CasAcceptancePayloadOverrides,
) -> CasAcceptancePayload {
    CasAcceptancePayload {
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_cas_input_slot_forms(Default::default())),
        requested_execution_scope: overrides
            .requested_execution_scope
            .unwrap_or(Some(IdempotencyScopeKind::StageExecution)),
    }
}

/// Standalone function mock implementing [`CasAcceptanceFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_accept_cas_forms(
    _deps: &CasAcceptanceDeps,
    _params: CasAcceptanceParams,
    _payload: CasAcceptancePayload,
) -> CasAcceptanceReturn {
    Ok(build_cas_output_slot_forms(Default::default()))
}

const _: CasAcceptanceFn = mock_accept_cas_forms;
