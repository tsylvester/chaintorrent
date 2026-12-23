//! Reusable `test-support` owned-object overrides and valid-object builders for [`super`]
//! (`CR-03`, `LC08`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use super::interface::{
    P256Error, P256ErrorClassification, P256ErrorParams, P256IntoSignatureErrorParams,
    P256SignErrorReason,
};

/// Optional field overrides for [`build_p256_error_params`] and [`build_p256_error`].
#[derive(Debug, Default)]
pub struct P256ErrorParamsOverrides {
    /// Optional replacement move-only [`P256ErrorClassification`].
    pub classification: Option<P256ErrorClassification>,
}

/// Builds a valid [`P256ErrorParams`] defaulting to `Sign { reason: SigningFailed,
/// unconsumed_signing_material: None }` (`CR-03`, `LC08`).
#[must_use]
pub fn build_p256_error_params(overrides: P256ErrorParamsOverrides) -> P256ErrorParams {
    P256ErrorParams {
        classification: overrides
            .classification
            .unwrap_or(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::SigningFailed,
                unconsumed_signing_material: None,
            }),
    }
}

/// Builds a real move-only [`P256Error`] by delegating to [`P256Error::new`] over
/// [`build_p256_error_params`] (`CR-03`, `LC08`).
#[must_use]
pub fn build_p256_error(overrides: P256ErrorParamsOverrides) -> P256Error {
    P256Error::new(build_p256_error_params(overrides))
}

/// Optional field overrides for [`build_p256_into_signature_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256IntoSignatureErrorParamsOverrides {
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`P256IntoSignatureErrorParams`] defaulting `stage_idempotency_key` via
/// [`boundary_wrappers::idempotency_primitives::build_stage_idempotency_key`] (`CR-03`, `LC08`).
#[must_use]
pub fn build_p256_into_signature_error_params(
    overrides: P256IntoSignatureErrorParamsOverrides,
) -> P256IntoSignatureErrorParams {
    P256IntoSignatureErrorParams {
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}
