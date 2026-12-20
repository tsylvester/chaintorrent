//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreInputSlotForms, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, build_credential_store_declaration,
    build_credential_store_input_slot_forms, build_credential_store_output_slot_forms,
    build_credential_store_stage_plan_params,
};

use super::interface::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, CredentialStoreAcceptanceReturn,
};

/// Fieldless overrides bundle for [`build_credential_store_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptanceDepsOverrides {}

/// Builds a valid [`CredentialStoreAcceptanceDeps`].
#[must_use]
pub const fn build_credential_store_acceptance_deps(
    overrides: CredentialStoreAcceptanceDepsOverrides,
) -> CredentialStoreAcceptanceDeps {
    let CredentialStoreAcceptanceDepsOverrides {} = overrides;
    CredentialStoreAcceptanceDeps {}
}

/// Optional field overrides for [`build_credential_store_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptanceParamsOverrides {
    /// Optional replacement [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement [`CredentialStoreStagePlanParams`].
    pub plan_params: Option<CredentialStoreStagePlanParams>,
}

/// Builds a mutually admitted [`CredentialStoreAcceptanceParams`] pairing a cohesive [`CredentialStoreDeclaration`] with a `StoreWrappingKey` [`CredentialStoreStagePlanParams`] (`saga_wiring_present: true`, `admits_crash_repetition: true`) for an authorized holder principal.
#[must_use]
pub fn build_credential_store_acceptance_params(
    overrides: CredentialStoreAcceptanceParamsOverrides,
) -> CredentialStoreAcceptanceParams {
    CredentialStoreAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_credential_store_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptancePayloadOverrides {
    /// Optional replacement [`CredentialStoreInputSlotForms`].
    pub input_forms: Option<CredentialStoreInputSlotForms>,
}

/// Builds a valid [`CredentialStoreAcceptancePayload`] matching the default [`build_credential_store_acceptance_params`] holder-principal and wrapping-key forms.
#[must_use]
pub fn build_credential_store_acceptance_payload(
    overrides: CredentialStoreAcceptancePayloadOverrides,
) -> CredentialStoreAcceptancePayload {
    CredentialStoreAcceptancePayload {
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_credential_store_input_slot_forms(Default::default())),
    }
}

/// Production-typed standalone function mock conforming to [`super::CredentialStoreAcceptanceFn`].
pub fn mock_accept_credential_store(
    _deps: &CredentialStoreAcceptanceDeps,
    _params: CredentialStoreAcceptanceParams,
    _payload: CredentialStoreAcceptancePayload,
) -> CredentialStoreAcceptanceReturn {
    Ok(build_credential_store_output_slot_forms(Default::default()))
}
