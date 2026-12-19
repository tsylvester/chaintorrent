//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] (`CR-03`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use entropy_port::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};
use signature_port::declaration::SingleUseSigningMaterial;

use crate::declaration::MlDsa87Declaration;

use super::interface::{
    MlDsa87Error, MlDsa87ErrorParams, MlDsa87ErrorReason, MlDsa87IdentifierAdmissionError,
    MlDsa87IdentifierAdmissionErrorParams, MlDsa87IdentifierDomain,
    MlDsa87SignErrorConversionParams, MlDsa87VerifyErrorConversionParams,
};

const DEFAULT_UNRECOGNIZED_IDENTIFIER_NAME: &str = "unrecognized_identifier";

/// Optional field overrides for [`build_ml_dsa_87_identifier_admission_error_params`] and [`build_ml_dsa_87_identifier_admission_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlDsa87IdentifierAdmissionErrorParamsOverrides {
    /// Optional replacement closed [`MlDsa87IdentifierDomain`].
    pub domain: Option<MlDsa87IdentifierDomain>,
    /// Optional replacement unrecognized boundary name (`"unrecognized_identifier"` by default).
    pub unrecognized_name: Option<String>,
}

/// Builds valid [`MlDsa87IdentifierAdmissionErrorParams`] with overridable defaults.
#[must_use]
pub fn build_ml_dsa_87_identifier_admission_error_params(
    overrides: MlDsa87IdentifierAdmissionErrorParamsOverrides,
) -> MlDsa87IdentifierAdmissionErrorParams {
    MlDsa87IdentifierAdmissionErrorParams {
        domain: overrides.domain.unwrap_or(MlDsa87IdentifierDomain::Domain),
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| DEFAULT_UNRECOGNIZED_IDENTIFIER_NAME.to_owned()),
    }
}

/// Builds a valid [`MlDsa87IdentifierAdmissionError`] with overridable defaults.
#[must_use]
pub fn build_ml_dsa_87_identifier_admission_error(
    overrides: MlDsa87IdentifierAdmissionErrorParamsOverrides,
) -> MlDsa87IdentifierAdmissionError {
    let params = build_ml_dsa_87_identifier_admission_error_params(overrides);
    MlDsa87IdentifierAdmissionError {
        domain: params.domain,
        unrecognized_name: params.unrecognized_name,
    }
}

/// Optional field overrides for [`build_ml_dsa_87_error_params`] and [`build_ml_dsa_87_error`].
#[derive(Debug, Default)]
pub struct MlDsa87ErrorParamsOverrides {
    /// Optional replacement move-only [`MlDsa87ErrorReason`].
    pub reason: Option<MlDsa87ErrorReason>,
}

/// Builds valid [`MlDsa87ErrorParams`] defaulting `reason` via `entropy_port::error::build_entropy_error`.
#[must_use]
pub fn build_ml_dsa_87_error_params(overrides: MlDsa87ErrorParamsOverrides) -> MlDsa87ErrorParams {
    MlDsa87ErrorParams {
        reason: overrides.reason.unwrap_or_else(|| {
            MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid move-only [`MlDsa87Error`] with overridable defaults.
#[must_use]
pub fn build_ml_dsa_87_error(overrides: MlDsa87ErrorParamsOverrides) -> MlDsa87Error {
    let params = build_ml_dsa_87_error_params(overrides);
    MlDsa87Error {
        reason: params.reason,
    }
}

/// Optional field overrides for [`build_ml_dsa_87_sign_error_conversion_params`] (handed `declaration` taken as leading parameter).
#[derive(Debug, Default)]
pub struct MlDsa87SignErrorConversionParamsOverrides {
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `Option<SingleUseSigningMaterial>` (outer `Some` overrides presence).
    pub unconsumed_signing_material: Option<Option<SingleUseSigningMaterial>>,
}

/// Builds valid [`MlDsa87SignErrorConversionParams`] over handed `declaration`, defaulting `stage_idempotency_key` via `build_stage_idempotency_key` and `unconsumed_signing_material` to `None`.
#[must_use]
pub fn build_ml_dsa_87_sign_error_conversion_params<'a>(
    declaration: &'a MlDsa87Declaration,
    overrides: MlDsa87SignErrorConversionParamsOverrides,
) -> MlDsa87SignErrorConversionParams<'a> {
    MlDsa87SignErrorConversionParams {
        declaration,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_signing_material: overrides.unconsumed_signing_material.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_ml_dsa_87_verify_error_conversion_params`] (handed `declaration` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlDsa87VerifyErrorConversionParamsOverrides {
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds valid [`MlDsa87VerifyErrorConversionParams`] over handed `declaration`, defaulting `stage_idempotency_key` via `build_stage_idempotency_key`.
#[must_use]
pub fn build_ml_dsa_87_verify_error_conversion_params<'a>(
    declaration: &'a MlDsa87Declaration,
    overrides: MlDsa87VerifyErrorConversionParamsOverrides,
) -> MlDsa87VerifyErrorConversionParams<'a> {
    MlDsa87VerifyErrorConversionParams {
        declaration,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}
