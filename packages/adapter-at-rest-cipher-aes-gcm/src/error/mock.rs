//! Reusable `test-support` `Option`-override builders for [`super`] constructor parameters, [`super::Aes256GcmAtRestError`], and split recovery records (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{
    AtRestCipherOperation, AtRestContextFormDescriptor, AtRestRecoverableInput,
    AtRestRecoverableInputOverrides, build_at_rest_recoverable_input,
};
use at_rest_cipher_port::error::AtRestPreEffectDisposition;

use super::interface::{
    Aes256GcmAtRestError, Aes256GcmAtRestErrorCause, Aes256GcmAtRestErrorNewParams,
    Aes256GcmAtRestErrorSplit, Aes256GcmAtRestFailure,
};

/// Optional field overrides for [`build_aes_256_gcm_at_rest_error_new_params`] and [`build_aes_256_gcm_at_rest_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmAtRestErrorNewParamsOverrides {
    /// Optional replacement cohesive [`AtRestCipherOperation`].
    pub operation: Option<AtRestCipherOperation>,
    /// Optional replacement partitioned [`Aes256GcmAtRestFailure`].
    pub failure: Option<Aes256GcmAtRestFailure>,
}

/// Builds a valid [`Aes256GcmAtRestErrorNewParams`] defaulting to `Seal` with `PreEffectFailure`, `ManagedKeySlotUnavailable` on `HolderKeyringRootEvm`, and `recoverable_input: None`.
#[must_use]
pub fn build_aes_256_gcm_at_rest_error_new_params(
    overrides: Aes256GcmAtRestErrorNewParamsOverrides,
) -> Aes256GcmAtRestErrorNewParams {
    Aes256GcmAtRestErrorNewParams {
        operation: overrides.operation.unwrap_or(AtRestCipherOperation::Seal),
        failure: overrides
            .failure
            .unwrap_or(Aes256GcmAtRestFailure::PreEffect {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                cause: Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable {
                    context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                },
                recoverable_input: None,
            }),
    }
}

/// Builds a valid [`Aes256GcmAtRestError`] through [`Aes256GcmAtRestError::new`].
#[must_use]
pub fn build_aes_256_gcm_at_rest_error(
    overrides: Aes256GcmAtRestErrorNewParamsOverrides,
) -> Aes256GcmAtRestError {
    Aes256GcmAtRestError::new(build_aes_256_gcm_at_rest_error_new_params(overrides))
}

/// Optional field overrides for [`build_aes_256_gcm_at_rest_error_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256GcmAtRestErrorSplitOverrides {
    /// Optional replacement stripped [`Aes256GcmAtRestError`].
    pub error: Option<Aes256GcmAtRestError>,
    /// Optional replacement extracted [`AtRestRecoverableInput`].
    pub unconsumed_input: Option<Option<AtRestRecoverableInput>>,
}

/// Builds a valid move-only [`Aes256GcmAtRestErrorSplit`] pairing a stripped [`Aes256GcmAtRestError`] with a default unconsumed [`AtRestRecoverableInput`].
#[must_use]
pub fn build_aes_256_gcm_at_rest_error_split(
    overrides: Aes256GcmAtRestErrorSplitOverrides,
) -> Aes256GcmAtRestErrorSplit {
    let error = overrides.error.unwrap_or_else(|| {
        build_aes_256_gcm_at_rest_error(Aes256GcmAtRestErrorNewParamsOverrides::default())
    });
    let unconsumed_input = overrides.unconsumed_input.unwrap_or_else(|| {
        Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides::default(),
        ))
    });
    Aes256GcmAtRestErrorSplit {
        error,
        unconsumed_input,
    }
}
