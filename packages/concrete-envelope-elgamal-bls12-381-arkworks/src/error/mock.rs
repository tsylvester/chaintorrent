//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOperation};
use envelope_port::error::{
    EnvelopeUnconsumedSingleUseInputs, EnvelopeUnconsumedSingleUseInputsOverrides,
    build_envelope_unconsumed_single_use_inputs,
};

use super::interface::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381ArkworksErrorParts,
    ElgamalBls12_381RefusalDetail,
};

/// Optional field overrides for [`build_elgamal_bls12_381_arkworks_error_constructor_params`] and [`build_elgamal_bls12_381_arkworks_error`].
#[derive(Debug, Default)]
pub struct ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeOperation`] (defaults to [`EnvelopeOperation::Wrap`]).
    pub operation: Option<EnvelopeOperation>,
    /// Optional replacement [`ElgamalBls12_381ArkworksErrorCause`] (defaults to `InputReceiptDecode` on `RecipientPublicKey`).
    pub cause: Option<ElgamalBls12_381ArkworksErrorCause>,
    /// Optional replacement [`EnvelopeUnconsumedSingleUseInputs`] (defaults to empty).
    pub unconsumed_single_use_inputs: Option<EnvelopeUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ElgamalBls12_381ArkworksErrorConstructorParams`] with deterministic secret-free defaults.
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_error_constructor_params(
    overrides: ElgamalBls12_381ArkworksErrorConstructorParamsOverrides,
) -> ElgamalBls12_381ArkworksErrorConstructorParams {
    ElgamalBls12_381ArkworksErrorConstructorParams {
        operation: overrides.operation.unwrap_or(EnvelopeOperation::Wrap),
        cause: overrides
            .cause
            .unwrap_or(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
            )),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid [`ElgamalBls12_381ArkworksError`] via [`ElgamalBls12_381ArkworksError::new`].
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_error(
    overrides: ElgamalBls12_381ArkworksErrorConstructorParamsOverrides,
) -> ElgamalBls12_381ArkworksError {
    ElgamalBls12_381ArkworksError::new(build_elgamal_bls12_381_arkworks_error_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_elgamal_bls12_381_arkworks_error_parts`].
#[derive(Debug, Default)]
pub struct ElgamalBls12_381ArkworksErrorPartsOverrides {
    /// Optional replacement [`EnvelopeOperation`] (defaults to [`EnvelopeOperation::Wrap`]).
    pub operation: Option<EnvelopeOperation>,
    /// Optional replacement [`ElgamalBls12_381ArkworksErrorCause`] (defaults to `InputReceiptDecode` on `RecipientPublicKey`).
    pub cause: Option<ElgamalBls12_381ArkworksErrorCause>,
    /// Optional replacement [`EnvelopeUnconsumedSingleUseInputs`] (defaults to empty).
    pub unconsumed_single_use_inputs: Option<EnvelopeUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`ElgamalBls12_381ArkworksErrorParts`] with deterministic secret-free defaults.
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_error_parts(
    overrides: ElgamalBls12_381ArkworksErrorPartsOverrides,
) -> ElgamalBls12_381ArkworksErrorParts {
    ElgamalBls12_381ArkworksErrorParts {
        operation: overrides.operation.unwrap_or(EnvelopeOperation::Wrap),
        cause: overrides
            .cause
            .unwrap_or(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
            )),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )
        }),
    }
}
