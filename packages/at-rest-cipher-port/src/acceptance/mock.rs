//! Reusable `test-support` builders and production-signature function mock for [`super`].

use crate::declaration::{
    AtRestCipherDeclaration, AtRestCipherPlanParams, AtRestComputedOutputForms,
    AtRestInputSlotForms, build_at_rest_cipher_declaration, build_at_rest_cipher_plan_params,
    build_at_rest_ciphertext_receipt_params, build_at_rest_seal_input_slots,
};

use super::interface::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    AtRestCipherAcceptanceReturn,
};

/// Optional field overrides for [`build_at_rest_cipher_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptanceDepsOverrides;

/// Builds a valid [`AtRestCipherAcceptanceDeps`] instance.
#[must_use]
pub const fn build_at_rest_cipher_acceptance_deps(
    _overrides: AtRestCipherAcceptanceDepsOverrides,
) -> AtRestCipherAcceptanceDeps {
    AtRestCipherAcceptanceDeps
}

/// Optional field overrides for [`build_at_rest_cipher_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptanceParamsOverrides {
    /// Optional replacement `declaration`.
    pub declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement `plan_params`.
    pub plan_params: Option<AtRestCipherPlanParams>,
}

/// Builds valid [`AtRestCipherAcceptanceParams`] defaulting to `Seal` on `HolderKeyring` (`Root`) for `Aes256Gcm`.
#[must_use]
pub fn build_at_rest_cipher_acceptance_params(
    overrides: AtRestCipherAcceptanceParamsOverrides,
) -> AtRestCipherAcceptanceParams {
    AtRestCipherAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_at_rest_cipher_declaration(Default::default())),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_at_rest_cipher_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_at_rest_cipher_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptancePayloadOverrides {
    /// Optional replacement `input_slot_forms`.
    pub input_slot_forms: Option<AtRestInputSlotForms>,
}

/// Builds a valid [`AtRestCipherAcceptancePayload`] aligned with [`build_at_rest_cipher_acceptance_params`] defaults.
#[must_use]
pub fn build_at_rest_cipher_acceptance_payload(
    overrides: AtRestCipherAcceptancePayloadOverrides,
) -> AtRestCipherAcceptancePayload {
    AtRestCipherAcceptancePayload {
        input_slot_forms: overrides.input_slot_forms.unwrap_or_else(|| {
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(Default::default()))
        }),
    }
}

/// Production-signature function mock matching [`super::AtRestCipherAcceptanceFn`].
pub fn mock_accept_at_rest_cipher_forms(
    _deps: &AtRestCipherAcceptanceDeps,
    _params: AtRestCipherAcceptanceParams,
    _payload: AtRestCipherAcceptancePayload,
) -> AtRestCipherAcceptanceReturn {
    Ok(AtRestComputedOutputForms::SealedCiphertext {
        ciphertext_form: build_at_rest_ciphertext_receipt_params(Default::default()).accepted_form,
    })
}
