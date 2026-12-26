//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use kem_port::declaration::{KemIdentifier, KemOperation};
use kem_port::error::{
    KemSingleUseProductKind, KemUnconsumedInput, build_kem_unconsumed_input_for_kind,
};

use crate::declaration::Bb1Bls12_381ArkworksVerificationPosture;

use super::interface::{
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorParams,
    Bb1Bls12_381ArkworksErrorParts, Bb1Bls12_381ArkworksPairingCheckFailure,
    Bb1Bls12_381ArkworksRecoveryParams,
};

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_error_params`] and [`build_bb1_bls12_381_arkworks_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksErrorParamsOverrides {
    /// Optional replacement [`KemOperation`] (defaults to [`KemOperation::Decapsulate`]).
    pub operation: Option<KemOperation>,
    /// Optional replacement [`Bb1Bls12_381ArkworksErrorCause`] (defaults to `PairingVerification` with `CredentialEquation`).
    pub cause: Option<Bb1Bls12_381ArkworksErrorCause>,
}

/// Builds a valid [`Bb1Bls12_381ArkworksErrorParams`] with documented local-refusal defaults and caller overrides.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_error_params(
    overrides: Bb1Bls12_381ArkworksErrorParamsOverrides,
) -> Bb1Bls12_381ArkworksErrorParams {
    Bb1Bls12_381ArkworksErrorParams {
        operation: overrides.operation.unwrap_or(KemOperation::Decapsulate),
        cause: overrides
            .cause
            .unwrap_or(Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                posture:
                    Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck,
                reason: Bb1Bls12_381ArkworksPairingCheckFailure::CredentialEquation,
            }),
    }
}

/// Builds a valid [`Bb1Bls12_381ArkworksError`] via [`Bb1Bls12_381ArkworksError::new`].
#[must_use]
pub fn build_bb1_bls12_381_arkworks_error(
    overrides: Bb1Bls12_381ArkworksErrorParamsOverrides,
) -> Bb1Bls12_381ArkworksError {
    Bb1Bls12_381ArkworksError::new(build_bb1_bls12_381_arkworks_error_params(overrides))
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksErrorPartsOverrides {
    /// Optional replacement [`KemIdentifier`] (defaults to [`KemIdentifier::Bb1Bls12_381Arkworks`]).
    pub member: Option<KemIdentifier>,
    /// Optional replacement [`KemOperation`] (defaults to [`KemOperation::Decapsulate`]).
    pub operation: Option<KemOperation>,
    /// Optional replacement [`Bb1Bls12_381ArkworksErrorCause`] (defaults to `PairingVerification` with `CredentialEquation`).
    pub cause: Option<Bb1Bls12_381ArkworksErrorCause>,
}

/// Builds a valid [`Bb1Bls12_381ArkworksErrorParts`] with documented defaults aligned to [`build_bb1_bls12_381_arkworks_error_params`].
#[must_use]
pub fn build_bb1_bls12_381_arkworks_error_parts(
    overrides: Bb1Bls12_381ArkworksErrorPartsOverrides,
) -> Bb1Bls12_381ArkworksErrorParts {
    let params =
        build_bb1_bls12_381_arkworks_error_params(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: overrides.operation,
            cause: overrides.cause,
        });
    Bb1Bls12_381ArkworksErrorParts {
        member: overrides
            .member
            .unwrap_or(KemIdentifier::Bb1Bls12_381Arkworks),
        operation: params.operation,
        cause: params.cause,
    }
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_recovery_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksRecoveryParamsOverrides {
    /// Optional replacement `Option<KemUnconsumedInput>` (`Some(None)` clears recovery; `None` defaults to an unconsumed `IssuanceSecret` fixture).
    pub unconsumed_single_use: Option<Option<KemUnconsumedInput>>,
}

/// Builds a valid [`Bb1Bls12_381ArkworksRecoveryParams`] defaulting to an unconsumed [`KemSingleUseProductKind::IssuanceSecret`] wrapper.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_recovery_params(
    overrides: Bb1Bls12_381ArkworksRecoveryParamsOverrides,
) -> Bb1Bls12_381ArkworksRecoveryParams {
    let unconsumed_single_use = match overrides.unconsumed_single_use {
        Some(explicit) => explicit,
        None => Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::IssuanceSecret,
        )),
    };
    Bb1Bls12_381ArkworksRecoveryParams {
        unconsumed_single_use,
    }
}
