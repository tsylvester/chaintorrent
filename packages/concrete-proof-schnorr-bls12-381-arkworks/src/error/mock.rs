//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

use proof_port::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use proof_port::error::{
    DeliveryProofErrorContext, DeliveryProofErrorContextOverrides, DeliveryProofUnconsumedInputs,
    build_delivery_proof_error_context,
};

use super::interface::{
    LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorParams,
    LiftSchnorrBls12_381ArkworksErrorPayload, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksFailure, SchnorrBls12_381ArkworksFailureParams,
    SchnorrBls12_381ArkworksFailureParts, SchnorrBls12_381ArkworksSlotRefusalKind,
};

/// Optional field overrides for [`build_lift_schnorr_bls12_381_arkworks_error_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftSchnorrBls12_381ArkworksErrorDepsOverrides {}

/// Builds a valid fieldless [`LiftSchnorrBls12_381ArkworksErrorDeps`].
#[must_use]
pub fn build_lift_schnorr_bls12_381_arkworks_error_deps(
    overrides: LiftSchnorrBls12_381ArkworksErrorDepsOverrides,
) -> LiftSchnorrBls12_381ArkworksErrorDeps {
    let _ = overrides;
    LiftSchnorrBls12_381ArkworksErrorDeps {}
}

/// Optional field overrides for [`build_lift_schnorr_bls12_381_arkworks_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftSchnorrBls12_381ArkworksErrorParamsOverrides {
    /// Optional replacement [`DeliveryProofErrorContext`].
    pub context: Option<DeliveryProofErrorContext>,
}

/// Builds valid [`LiftSchnorrBls12_381ArkworksErrorParams`] defaulting to `SchnorrBls12_381Arkworks` `ProveMint` stage context.
#[must_use]
pub fn build_lift_schnorr_bls12_381_arkworks_error_params(
    overrides: LiftSchnorrBls12_381ArkworksErrorParamsOverrides,
) -> LiftSchnorrBls12_381ArkworksErrorParams {
    LiftSchnorrBls12_381ArkworksErrorParams {
        context: overrides.context.unwrap_or_else(|| {
            build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)),
                operation: Some(Some(DeliveryProofOperationKind::ProveMint)),
                purpose: None,
                verifier_form: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_failure_params`].
#[derive(Debug, Default)]
pub struct SchnorrBls12_381ArkworksFailureParamsOverrides {
    /// Optional replacement [`SchnorrBls12_381ArkworksError`].
    pub error: Option<SchnorrBls12_381ArkworksError>,
    /// Optional replacement [`DeliveryProofUnconsumedInputs`].
    pub unconsumed_inputs: Option<DeliveryProofUnconsumedInputs>,
}

/// Builds valid move-only [`SchnorrBls12_381ArkworksFailureParams`] defaulting to `SlotEncoding(ProveMint, DeliveryStatement, MalformedEncoding)` with empty unconsumed inputs.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_failure_params(
    overrides: SchnorrBls12_381ArkworksFailureParamsOverrides,
) -> SchnorrBls12_381ArkworksFailureParams {
    SchnorrBls12_381ArkworksFailureParams {
        error: overrides
            .error
            .unwrap_or(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::DeliveryStatement,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
            }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(DeliveryProofUnconsumedInputs::none),
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_failure_parts`].
#[derive(Debug, Default)]
pub struct SchnorrBls12_381ArkworksFailurePartsOverrides {
    /// Optional replacement [`SchnorrBls12_381ArkworksError`].
    pub error: Option<SchnorrBls12_381ArkworksError>,
    /// Optional replacement [`DeliveryProofUnconsumedInputs`].
    pub unconsumed_inputs: Option<DeliveryProofUnconsumedInputs>,
}

/// Builds valid move-only [`SchnorrBls12_381ArkworksFailureParts`] aligned with [`build_schnorr_bls12_381_arkworks_failure_params`] defaults.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_failure_parts(
    overrides: SchnorrBls12_381ArkworksFailurePartsOverrides,
) -> SchnorrBls12_381ArkworksFailureParts {
    SchnorrBls12_381ArkworksFailureParts {
        error: overrides
            .error
            .unwrap_or(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::DeliveryStatement,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
            }),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(DeliveryProofUnconsumedInputs::none),
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_failure`].
#[derive(Debug, Default)]
pub struct SchnorrBls12_381ArkworksFailureOverrides {
    /// Optional replacement [`SchnorrBls12_381ArkworksError`].
    pub error: Option<SchnorrBls12_381ArkworksError>,
    /// Optional replacement [`DeliveryProofUnconsumedInputs`].
    pub unconsumed_inputs: Option<DeliveryProofUnconsumedInputs>,
}

/// Builds a valid [`SchnorrBls12_381ArkworksFailure`] via [`SchnorrBls12_381ArkworksFailure::new`].
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_failure(
    overrides: SchnorrBls12_381ArkworksFailureOverrides,
) -> SchnorrBls12_381ArkworksFailure {
    SchnorrBls12_381ArkworksFailure::new(build_schnorr_bls12_381_arkworks_failure_params(
        SchnorrBls12_381ArkworksFailureParamsOverrides {
            error: overrides.error,
            unconsumed_inputs: overrides.unconsumed_inputs,
        },
    ))
}

/// Optional field overrides for [`build_lift_schnorr_bls12_381_arkworks_error_payload`].
#[derive(Debug, Default)]
pub struct LiftSchnorrBls12_381ArkworksErrorPayloadOverrides {
    /// Optional replacement [`SchnorrBls12_381ArkworksFailure`].
    pub failure: Option<SchnorrBls12_381ArkworksFailure>,
}

/// Builds a valid move-only [`LiftSchnorrBls12_381ArkworksErrorPayload`] defaulting to [`build_schnorr_bls12_381_arkworks_failure`].
#[must_use]
pub fn build_lift_schnorr_bls12_381_arkworks_error_payload(
    overrides: LiftSchnorrBls12_381ArkworksErrorPayloadOverrides,
) -> LiftSchnorrBls12_381ArkworksErrorPayload {
    LiftSchnorrBls12_381ArkworksErrorPayload {
        failure: overrides.failure.unwrap_or_else(|| {
            build_schnorr_bls12_381_arkworks_failure(
                SchnorrBls12_381ArkworksFailureOverrides::default(),
            )
        }),
    }
}
