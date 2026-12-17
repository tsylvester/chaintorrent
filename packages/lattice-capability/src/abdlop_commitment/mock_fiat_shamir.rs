//! Reusable `test-support` `Overrides` structs and `build_*` builders for `E84` `512`-bit `cSHAKE256-512`
//! QROM Fiat–Shamir stage and challenge-validation `Params`, `Payload`, and `SuccessReturn` types.

#![allow(clippy::expect_used)]

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement, AbdlopSymmetricChallenge,
    FiatShamirStage, MIN_GARBAGE_BOOST_LAMBDA, QromChainingDigest, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::{
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveAggregationStageChallengeSuccessReturn, DeriveBatchingStageChallengeParams,
    DeriveBatchingStageChallengePayload, DeriveBatchingStageChallengeSuccessReturn,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveChallengeStageSymmetricSuccessReturn, DeriveProjectionStageChallengeParams,
    DeriveProjectionStageChallengePayload, DeriveProjectionStageChallengeSuccessReturn,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeSuccessReturn,
};
use super::mock::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopProjectionMatrixConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, AbdlopSymmetricChallengeOverrides,
    QromChainingDigestOverrides, build_abdlop_modulus_ring, build_abdlop_projection_matrix,
    build_abdlop_ring_element, build_abdlop_symmetric_challenge, build_qrom_chaining_digest,
};

/// Optional field overrides for [`build_derive_projection_stage_challenge_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveProjectionStageChallengeParamsOverrides {
    /// Optional replacement `execution_count` (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1` by default).
    pub execution_count: Option<usize>,
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `projection_rows` (`degree.degree()` by default).
    pub projection_rows: Option<usize>,
    /// Optional replacement `projected_columns` (`degree.degree()` by default).
    pub projected_columns: Option<usize>,
}

/// Builds valid [`DeriveProjectionStageChallengeParams`].
pub fn build_derive_projection_stage_challenge_params(
    overrides: DeriveProjectionStageChallengeParamsOverrides,
) -> DeriveProjectionStageChallengeParams {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    DeriveProjectionStageChallengeParams {
        execution_count: overrides
            .execution_count
            .unwrap_or(SINGLE_PROTOCOL_EXECUTION_COUNT),
        degree,
        projection_rows: overrides.projection_rows.unwrap_or_else(|| degree.degree()),
        projected_columns: overrides
            .projected_columns
            .unwrap_or_else(|| degree.degree()),
    }
}

/// Optional overrides for [`build_derive_projection_stage_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveProjectionStageChallengePayloadOverrides;

/// Builds valid [`DeriveProjectionStageChallengePayload`], handing borrowed `context_tag`, `statement_bytes`, and `stage_message_bytes` ahead of `overrides`.
pub fn build_derive_projection_stage_challenge_payload<'a>(
    context_tag: &'a [u8],
    statement_bytes: &'a [u8],
    stage_message_bytes: &'a [u8],
    _overrides: DeriveProjectionStageChallengePayloadOverrides,
) -> DeriveProjectionStageChallengePayload<'a> {
    DeriveProjectionStageChallengePayload {
        context_tag,
        statement_bytes,
        stage_message_bytes,
    }
}

/// Optional field overrides for [`build_derive_projection_stage_challenge_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveProjectionStageChallengeSuccessReturnOverrides {
    /// Optional replacement `chaining_digest`.
    pub chaining_digest: Option<QromChainingDigest>,
    /// Optional replacement `projection_matrix`.
    pub projection_matrix: Option<AbdlopProjectionMatrix>,
}

/// Builds valid [`DeriveProjectionStageChallengeSuccessReturn`].
pub fn build_derive_projection_stage_challenge_success_return(
    overrides: DeriveProjectionStageChallengeSuccessReturnOverrides,
) -> DeriveProjectionStageChallengeSuccessReturn {
    DeriveProjectionStageChallengeSuccessReturn {
        chaining_digest: overrides.chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::ProjectionStage),
                bytes: None,
            })
        }),
        projection_matrix: overrides.projection_matrix.unwrap_or_else(|| {
            build_abdlop_projection_matrix(
                AbdlopProjectionMatrixConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_derive_aggregation_stage_challenge_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveAggregationStageChallengeParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `garbage_boost_lambda` (`MIN_GARBAGE_BOOST_LAMBDA = 2` by default).
    pub garbage_boost_lambda: Option<usize>,
    /// Optional replacement `evaluation_count` (`2` by default).
    pub evaluation_count: Option<usize>,
}

/// Builds valid [`DeriveAggregationStageChallengeParams`].
pub fn build_derive_aggregation_stage_challenge_params(
    overrides: DeriveAggregationStageChallengeParamsOverrides,
) -> DeriveAggregationStageChallengeParams {
    DeriveAggregationStageChallengeParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        garbage_boost_lambda: overrides
            .garbage_boost_lambda
            .unwrap_or(MIN_GARBAGE_BOOST_LAMBDA),
        evaluation_count: overrides.evaluation_count.unwrap_or(2),
    }
}

/// Optional overrides for [`build_derive_aggregation_stage_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveAggregationStageChallengePayloadOverrides;

/// Builds valid [`DeriveAggregationStageChallengePayload`], handing borrowed `previous_digest` and `stage_message_bytes` ahead of `overrides`.
pub fn build_derive_aggregation_stage_challenge_payload<'a>(
    previous_digest: &'a QromChainingDigest,
    stage_message_bytes: &'a [u8],
    _overrides: DeriveAggregationStageChallengePayloadOverrides,
) -> DeriveAggregationStageChallengePayload<'a> {
    DeriveAggregationStageChallengePayload {
        previous_digest,
        stage_message_bytes,
    }
}

/// Optional field overrides for [`build_derive_aggregation_stage_challenge_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveAggregationStageChallengeSuccessReturnOverrides {
    /// Optional replacement `chaining_digest`.
    pub chaining_digest: Option<QromChainingDigest>,
    /// Optional replacement `aggregation_scalars`.
    pub aggregation_scalars: Option<Vec<Vec<u128>>>,
}

/// Builds valid [`DeriveAggregationStageChallengeSuccessReturn`].
pub fn build_derive_aggregation_stage_challenge_success_return(
    overrides: DeriveAggregationStageChallengeSuccessReturnOverrides,
) -> DeriveAggregationStageChallengeSuccessReturn {
    DeriveAggregationStageChallengeSuccessReturn {
        chaining_digest: overrides.chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::AggregationStage),
                bytes: None,
            })
        }),
        aggregation_scalars: overrides
            .aggregation_scalars
            .unwrap_or_else(|| vec![vec![1_u128, 2_u128], vec![3_u128, 4_u128]]),
    }
}

/// Optional field overrides for [`build_derive_batching_stage_challenge_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveBatchingStageChallengeParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `quadratic_count` (`2` by default).
    pub quadratic_count: Option<usize>,
}

/// Builds valid [`DeriveBatchingStageChallengeParams`].
pub fn build_derive_batching_stage_challenge_params(
    overrides: DeriveBatchingStageChallengeParamsOverrides,
) -> DeriveBatchingStageChallengeParams {
    DeriveBatchingStageChallengeParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        quadratic_count: overrides.quadratic_count.unwrap_or(2),
    }
}

/// Optional overrides for [`build_derive_batching_stage_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveBatchingStageChallengePayloadOverrides;

/// Builds valid [`DeriveBatchingStageChallengePayload`], handing borrowed `previous_digest` and `stage_message_bytes` ahead of `overrides`.
pub fn build_derive_batching_stage_challenge_payload<'a>(
    previous_digest: &'a QromChainingDigest,
    stage_message_bytes: &'a [u8],
    _overrides: DeriveBatchingStageChallengePayloadOverrides,
) -> DeriveBatchingStageChallengePayload<'a> {
    DeriveBatchingStageChallengePayload {
        previous_digest,
        stage_message_bytes,
    }
}

/// Optional field overrides for [`build_derive_batching_stage_challenge_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveBatchingStageChallengeSuccessReturnOverrides {
    /// Optional replacement `chaining_digest`.
    pub chaining_digest: Option<QromChainingDigest>,
    /// Optional replacement `batching_weights`.
    pub batching_weights: Option<Vec<AbdlopRingElement>>,
}

/// Builds valid [`DeriveBatchingStageChallengeSuccessReturn`].
pub fn build_derive_batching_stage_challenge_success_return(
    overrides: DeriveBatchingStageChallengeSuccessReturnOverrides,
) -> DeriveBatchingStageChallengeSuccessReturn {
    let default_el =
        build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides::default());
    DeriveBatchingStageChallengeSuccessReturn {
        chaining_digest: overrides.chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::BatchingStage),
                bytes: None,
            })
        }),
        batching_weights: overrides
            .batching_weights
            .unwrap_or_else(|| vec![default_el; 2]),
    }
}

/// Optional field overrides for [`build_derive_challenge_stage_symmetric_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveChallengeStageSymmetricParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `challenge_kappa` (`1` by default).
    pub challenge_kappa: Option<u64>,
    /// Optional replacement `challenge_eta` (`96` by default).
    pub challenge_eta: Option<u64>,
}

/// Builds valid [`DeriveChallengeStageSymmetricParams`].
pub fn build_derive_challenge_stage_symmetric_params(
    overrides: DeriveChallengeStageSymmetricParamsOverrides,
) -> DeriveChallengeStageSymmetricParams {
    DeriveChallengeStageSymmetricParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        challenge_kappa: overrides.challenge_kappa.unwrap_or(1),
        challenge_eta: overrides.challenge_eta.unwrap_or(96),
    }
}

/// Optional overrides for [`build_derive_challenge_stage_symmetric_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveChallengeStageSymmetricPayloadOverrides;

/// Builds valid [`DeriveChallengeStageSymmetricPayload`], handing borrowed `previous_digest` and `stage_message_bytes` ahead of `overrides`.
pub fn build_derive_challenge_stage_symmetric_payload<'a>(
    previous_digest: &'a QromChainingDigest,
    stage_message_bytes: &'a [u8],
    _overrides: DeriveChallengeStageSymmetricPayloadOverrides,
) -> DeriveChallengeStageSymmetricPayload<'a> {
    DeriveChallengeStageSymmetricPayload {
        previous_digest,
        stage_message_bytes,
    }
}

/// Optional field overrides for [`build_derive_challenge_stage_symmetric_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeriveChallengeStageSymmetricSuccessReturnOverrides {
    /// Optional replacement `chaining_digest`.
    pub chaining_digest: Option<QromChainingDigest>,
    /// Optional replacement `challenge`.
    pub challenge: Option<AbdlopSymmetricChallenge>,
}

/// Builds valid [`DeriveChallengeStageSymmetricSuccessReturn`].
pub fn build_derive_challenge_stage_symmetric_success_return(
    overrides: DeriveChallengeStageSymmetricSuccessReturnOverrides,
) -> DeriveChallengeStageSymmetricSuccessReturn {
    DeriveChallengeStageSymmetricSuccessReturn {
        chaining_digest: overrides.chaining_digest.unwrap_or_else(|| {
            build_qrom_chaining_digest(QromChainingDigestOverrides {
                stage: Some(FiatShamirStage::ChallengeStage),
                bytes: None,
            })
        }),
        challenge: overrides.challenge.unwrap_or_else(|| {
            build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validate_symmetric_challenge_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateSymmetricChallengeParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `challenge_kappa` (`1` by default).
    pub challenge_kappa: Option<u64>,
    /// Optional replacement `challenge_eta` (`96` by default).
    pub challenge_eta: Option<u64>,
}

/// Builds valid [`ValidateSymmetricChallengeParams`].
pub fn build_validate_symmetric_challenge_params(
    overrides: ValidateSymmetricChallengeParamsOverrides,
) -> ValidateSymmetricChallengeParams {
    ValidateSymmetricChallengeParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        challenge_kappa: overrides.challenge_kappa.unwrap_or(1),
        challenge_eta: overrides.challenge_eta.unwrap_or(96),
    }
}

/// Optional overrides for [`build_validate_symmetric_challenge_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateSymmetricChallengePayloadOverrides;

/// Builds valid [`ValidateSymmetricChallengePayload`], handing borrowed `candidate` ahead of `overrides`.
pub fn build_validate_symmetric_challenge_payload<'a>(
    candidate: &'a SignedPolynomial,
    _overrides: ValidateSymmetricChallengePayloadOverrides,
) -> ValidateSymmetricChallengePayload<'a> {
    ValidateSymmetricChallengePayload { candidate }
}

/// Optional field overrides for [`build_validate_symmetric_challenge_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateSymmetricChallengeSuccessReturnOverrides {
    /// Optional replacement `challenge`.
    pub challenge: Option<AbdlopSymmetricChallenge>,
}

/// Builds valid [`ValidateSymmetricChallengeSuccessReturn`].
pub fn build_validate_symmetric_challenge_success_return(
    overrides: ValidateSymmetricChallengeSuccessReturnOverrides,
) -> ValidateSymmetricChallengeSuccessReturn {
    ValidateSymmetricChallengeSuccessReturn {
        challenge: overrides.challenge.unwrap_or_else(|| {
            build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides::default())
        }),
    }
}
