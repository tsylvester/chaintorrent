//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    WalletInputForms, WalletInputFormsOverrides, WalletMemberDeclaration,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOutputFormsOverrides,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParamsOverrides,
    build_wallet_input_forms, build_wallet_member_declaration, build_wallet_output_forms,
    build_wallet_stage_plan_params,
};

use super::interface::{
    AcceptWalletFormsDeps, AcceptWalletFormsParams, AcceptWalletFormsPayload,
    AcceptWalletFormsReturn,
};

/// Fieldless overrides struct for [`build_accept_wallet_forms_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsDepsOverrides;

/// Builds a valid [`AcceptWalletFormsDeps`].
#[must_use]
pub const fn build_accept_wallet_forms_deps(
    overrides: AcceptWalletFormsDepsOverrides,
) -> AcceptWalletFormsDeps {
    let AcceptWalletFormsDepsOverrides = overrides;
    AcceptWalletFormsDeps
}

/// Optional field overrides for [`build_accept_wallet_forms_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsParamsOverrides {
    /// Optional replacement [`WalletMemberDeclaration`].
    pub declaration: Option<WalletMemberDeclaration>,
    /// Optional replacement [`WalletStagePlanParams`].
    pub plan_params: Option<WalletStagePlanParams>,
    /// Optional replacement [`IdempotencyScopeKind`] execution scope.
    pub execution_scope: Option<IdempotencyScopeKind>,
}

/// Builds a mutually admitted [`AcceptWalletFormsParams`] defaulting `declaration`, `plan_params`, and `execution_scope` (`IdempotencyScopeKind::StageExecution`) over [`crate::declaration`] builders.
#[must_use]
pub fn build_accept_wallet_forms_params(
    overrides: AcceptWalletFormsParamsOverrides,
) -> AcceptWalletFormsParams {
    AcceptWalletFormsParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_wallet_member_declaration(
                WalletMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_wallet_stage_plan_params(
                WalletStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
    }
}

/// Optional field overrides for [`build_accept_wallet_forms_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsPayloadOverrides {
    /// Optional replacement [`WalletInputForms`].
    pub input_forms: Option<WalletInputForms>,
}

/// Builds a valid [`AcceptWalletFormsPayload`] compatible with default [`build_accept_wallet_forms_params`].
#[must_use]
pub fn build_accept_wallet_forms_payload(
    overrides: AcceptWalletFormsPayloadOverrides,
) -> AcceptWalletFormsPayload {
    AcceptWalletFormsPayload {
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_wallet_input_forms(WalletInputFormsOverrides::default())),
    }
}

/// Production-typed standalone function mock conforming to [`super::AcceptWalletFormsFn`] with zero extra parameters.
pub fn mock_accept_wallet_forms(
    _deps: &AcceptWalletFormsDeps,
    _params: AcceptWalletFormsParams,
    _payload: AcceptWalletFormsPayload,
) -> AcceptWalletFormsReturn {
    Ok(build_wallet_output_forms(
        WalletOutputFormsOverrides::default(),
    ))
}
