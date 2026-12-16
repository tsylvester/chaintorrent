//! Reusable `test-support` builders and function mock for [`super`].

use crate::declaration::{
    EnvelopeInputForms, EnvelopeMemberDeclaration, EnvelopeOutputForms, EnvelopeStagePlanParams,
    build_envelope_member_declaration, build_recipient_generate_keys_input_forms,
    build_recipient_generate_keys_output_forms, build_recipient_generate_keys_plan_params,
};

use super::interface::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload,
    EnvelopeAcceptanceReturn,
};

/// Optional field overrides for [`build_envelope_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeAcceptanceDepsOverrides;

/// Builds a valid [`EnvelopeAcceptanceDeps`] instance.
#[must_use]
pub const fn build_envelope_acceptance_deps(
    overrides: EnvelopeAcceptanceDepsOverrides,
) -> EnvelopeAcceptanceDeps {
    let EnvelopeAcceptanceDepsOverrides = overrides;
    EnvelopeAcceptanceDeps
}

/// Optional field overrides for [`build_envelope_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeAcceptanceParamsOverrides {
    /// Optional replacement validated [`EnvelopeMemberDeclaration`] (defaults to `MlweCat5`).
    pub declaration: Option<EnvelopeMemberDeclaration>,
    /// Optional replacement [`EnvelopeStagePlanParams`] (defaults to `RecipientGenerateKeys` on `Evm`).
    pub plan_params: Option<EnvelopeStagePlanParams>,
}

/// Builds a valid [`EnvelopeAcceptanceParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_envelope_acceptance_params(
    overrides: EnvelopeAcceptanceParamsOverrides,
) -> EnvelopeAcceptanceParams {
    EnvelopeAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_envelope_member_declaration(Default::default())),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(Default::default()),
            )
        }),
    }
}

/// Optional field overrides for [`build_envelope_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeAcceptancePayloadOverrides {
    /// Optional replacement [`EnvelopeInputForms`] (defaults to `RecipientGenerateKeys` matching default params).
    pub input_forms: Option<EnvelopeInputForms>,
}

/// Builds a valid [`EnvelopeAcceptancePayload`] instance aligned with [`build_envelope_acceptance_params`] defaults.
#[must_use]
pub fn build_envelope_acceptance_payload(
    overrides: EnvelopeAcceptancePayloadOverrides,
) -> EnvelopeAcceptancePayload {
    EnvelopeAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            EnvelopeInputForms::RecipientGenerateKeys(build_recipient_generate_keys_input_forms(
                Default::default(),
            ))
        }),
    }
}

/// Production-typed function mock matching [`super::EnvelopeAcceptanceFn`] with zero extra parameters.
pub fn mock_accept_envelope(
    _deps: &EnvelopeAcceptanceDeps,
    _params: EnvelopeAcceptanceParams,
    _payload: EnvelopeAcceptancePayload,
) -> EnvelopeAcceptanceReturn {
    Ok(EnvelopeOutputForms::RecipientGenerateKeys(
        build_recipient_generate_keys_output_forms(Default::default()),
    ))
}
