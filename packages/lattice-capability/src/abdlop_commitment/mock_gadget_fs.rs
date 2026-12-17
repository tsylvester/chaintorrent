//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface_gadget_fs`] exact
//! norm-gadget, approximate-range, and trace-garbage `Params`, `Payload`, and `SuccessReturn` types (re-exporting
//! `E84` Fiat–Shamir builders from [`super::mock_fiat_shamir`]).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::discrete_gaussian::{
    GaussianWidth, GaussianWidthConstructorParamsOverrides, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParamsOverrides,
    build_signed_polynomial,
};

use super::interface::{
    AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement, ExactNormClaim,
    ExactNormSlackGadget, MIN_GARBAGE_BOOST_LAMBDA,
};
use super::interface_gadget_fs::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload, ConjugateInnerProductSuccessReturn,
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload,
    DecomposeExactL2NormSlackSuccessReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsSuccessReturn,
    PackTraceGarbageEvaluationsParams, PackTraceGarbageEvaluationsPayload,
    PackTraceGarbageEvaluationsSuccessReturn, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, ProjectApproximateRangeSuccessReturn,
    VerifyApproximateRangeBoundParams, VerifyApproximateRangeBoundPayload,
    VerifyApproximateRangeBoundSuccessReturn, VerifyTraceGarbageVanishingParams,
    VerifyTraceGarbageVanishingPayload, VerifyTraceGarbageVanishingSuccessReturn,
};
use super::mock::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopRingElementConstructorParamsOverrides,
    ExactNormSlackGadgetOverrides, build_abdlop_modulus_ring, build_abdlop_ring_element,
    build_exact_norm_slack_gadget,
};
pub use super::mock_fiat_shamir::{
    DeriveAggregationStageChallengeParamsOverrides,
    DeriveAggregationStageChallengePayloadOverrides,
    DeriveAggregationStageChallengeSuccessReturnOverrides,
    DeriveBatchingStageChallengeParamsOverrides, DeriveBatchingStageChallengePayloadOverrides,
    DeriveBatchingStageChallengeSuccessReturnOverrides,
    DeriveChallengeStageSymmetricParamsOverrides, DeriveChallengeStageSymmetricPayloadOverrides,
    DeriveChallengeStageSymmetricSuccessReturnOverrides,
    DeriveProjectionStageChallengeParamsOverrides, DeriveProjectionStageChallengePayloadOverrides,
    DeriveProjectionStageChallengeSuccessReturnOverrides,
    ValidateSymmetricChallengeParamsOverrides, ValidateSymmetricChallengePayloadOverrides,
    ValidateSymmetricChallengeSuccessReturnOverrides,
    build_derive_aggregation_stage_challenge_params,
    build_derive_aggregation_stage_challenge_payload,
    build_derive_aggregation_stage_challenge_success_return,
    build_derive_batching_stage_challenge_params, build_derive_batching_stage_challenge_payload,
    build_derive_batching_stage_challenge_success_return,
    build_derive_challenge_stage_symmetric_params, build_derive_challenge_stage_symmetric_payload,
    build_derive_challenge_stage_symmetric_success_return,
    build_derive_projection_stage_challenge_params,
    build_derive_projection_stage_challenge_payload,
    build_derive_projection_stage_challenge_success_return,
    build_validate_symmetric_challenge_params, build_validate_symmetric_challenge_payload,
    build_validate_symmetric_challenge_success_return,
};

/// Optional field overrides for [`build_conjugate_inner_product_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConjugateInnerProductParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
}

/// Builds valid [`ConjugateInnerProductParams`].
pub fn build_conjugate_inner_product_params(
    overrides: ConjugateInnerProductParamsOverrides,
) -> ConjugateInnerProductParams {
    ConjugateInnerProductParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_conjugate_inner_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConjugateInnerProductPayloadOverrides;

/// Builds valid [`ConjugateInnerProductPayload`], handing borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_conjugate_inner_product_payload<'a>(
    lhs: &'a [AbdlopRingElement],
    rhs: &'a [AbdlopRingElement],
    _overrides: ConjugateInnerProductPayloadOverrides,
) -> ConjugateInnerProductPayload<'a> {
    ConjugateInnerProductPayload { lhs, rhs }
}

/// Optional field overrides for [`build_conjugate_inner_product_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConjugateInnerProductSuccessReturnOverrides {
    /// Optional replacement `product`.
    pub product: Option<AbdlopRingElement>,
}

/// Builds valid [`ConjugateInnerProductSuccessReturn`].
pub fn build_conjugate_inner_product_success_return(
    overrides: ConjugateInnerProductSuccessReturnOverrides,
) -> ConjugateInnerProductSuccessReturn {
    ConjugateInnerProductSuccessReturn {
        product: overrides.product.unwrap_or_else(|| {
            build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_decompose_exact_l2_norm_slack_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecomposeExactL2NormSlackParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `bound_squared` (`1_024` by default).
    pub bound_squared: Option<u128>,
    /// Optional replacement `projection_l2_bound_squared` (`1_024` by default).
    pub projection_l2_bound_squared: Option<u128>,
}

/// Builds valid [`DecomposeExactL2NormSlackParams`].
pub fn build_decompose_exact_l2_norm_slack_params(
    overrides: DecomposeExactL2NormSlackParamsOverrides,
) -> DecomposeExactL2NormSlackParams {
    DecomposeExactL2NormSlackParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        bound_squared: overrides.bound_squared.unwrap_or(1_024),
        projection_l2_bound_squared: overrides.projection_l2_bound_squared.unwrap_or(1_024),
    }
}

/// Optional overrides for [`build_decompose_exact_l2_norm_slack_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecomposeExactL2NormSlackPayloadOverrides;

/// Builds valid [`DecomposeExactL2NormSlackPayload`], handing borrowed `witness_vector` ahead of `overrides`.
pub fn build_decompose_exact_l2_norm_slack_payload<'a>(
    witness_vector: &'a [SignedPolynomial],
    _overrides: DecomposeExactL2NormSlackPayloadOverrides,
) -> DecomposeExactL2NormSlackPayload<'a> {
    DecomposeExactL2NormSlackPayload { witness_vector }
}

/// Optional field overrides for [`build_decompose_exact_l2_norm_slack_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecomposeExactL2NormSlackSuccessReturnOverrides {
    /// Optional replacement `gadget`.
    pub gadget: Option<ExactNormSlackGadget>,
}

/// Builds valid [`DecomposeExactL2NormSlackSuccessReturn`].
pub fn build_decompose_exact_l2_norm_slack_success_return(
    overrides: DecomposeExactL2NormSlackSuccessReturnOverrides,
) -> DecomposeExactL2NormSlackSuccessReturn {
    DecomposeExactL2NormSlackSuccessReturn {
        gadget: overrides.gadget.unwrap_or_else(|| {
            build_exact_norm_slack_gadget(ExactNormSlackGadgetOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_evaluate_exact_norm_residuals_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateExactNormResidualsParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `projection_l2_bound_squared` (`1_024` by default).
    pub projection_l2_bound_squared: Option<u128>,
}

/// Builds valid [`EvaluateExactNormResidualsParams`].
pub fn build_evaluate_exact_norm_residuals_params(
    overrides: EvaluateExactNormResidualsParamsOverrides,
) -> EvaluateExactNormResidualsParams {
    EvaluateExactNormResidualsParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        projection_l2_bound_squared: overrides.projection_l2_bound_squared.unwrap_or(1_024),
    }
}

/// Optional overrides for [`build_evaluate_exact_norm_residuals_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateExactNormResidualsPayloadOverrides;

/// Builds valid [`EvaluateExactNormResidualsPayload`], handing borrowed `claims` and `binary_elements` ahead of `overrides`.
pub fn build_evaluate_exact_norm_residuals_payload<'a>(
    claims: &'a [ExactNormClaim],
    binary_elements: &'a [AbdlopRingElement],
    _overrides: EvaluateExactNormResidualsPayloadOverrides,
) -> EvaluateExactNormResidualsPayload<'a> {
    EvaluateExactNormResidualsPayload {
        claims,
        binary_elements,
    }
}

/// Optional field overrides for [`build_evaluate_exact_norm_residuals_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluateExactNormResidualsSuccessReturnOverrides {
    /// Optional replacement `binary_residual`.
    pub binary_residual: Option<AbdlopRingElement>,
    /// Optional replacement `norm_residuals`.
    pub norm_residuals: Option<Vec<AbdlopRingElement>>,
}

/// Builds valid [`EvaluateExactNormResidualsSuccessReturn`].
pub fn build_evaluate_exact_norm_residuals_success_return(
    overrides: EvaluateExactNormResidualsSuccessReturnOverrides,
) -> EvaluateExactNormResidualsSuccessReturn {
    let default_el =
        build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides::default());
    EvaluateExactNormResidualsSuccessReturn {
        binary_residual: overrides
            .binary_residual
            .unwrap_or_else(|| default_el.clone()),
        norm_residuals: overrides.norm_residuals.unwrap_or_else(|| vec![default_el]),
    }
}

/// Optional field overrides for [`build_project_approximate_range_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProjectApproximateRangeParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `projection_rows` (`degree.degree()` by default).
    pub projection_rows: Option<usize>,
    /// Optional replacement `bimodal_sign` (`1` by default).
    pub bimodal_sign: Option<i8>,
    /// Optional replacement `width`.
    pub width: Option<GaussianWidth>,
    /// Optional replacement `max_projection_l2_squared` (`100_000_000_000` by default).
    pub max_projection_l2_squared: Option<u128>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds valid [`ProjectApproximateRangeParams`].
pub fn build_project_approximate_range_params(
    overrides: ProjectApproximateRangeParamsOverrides,
) -> ProjectApproximateRangeParams {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    ProjectApproximateRangeParams {
        degree,
        projection_rows: overrides.projection_rows.unwrap_or_else(|| degree.degree()),
        bimodal_sign: overrides.bimodal_sign.unwrap_or(1),
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(1_024),
                denominator: Some(1),
            })
        }),
        max_projection_l2_squared: overrides
            .max_projection_l2_squared
            .unwrap_or(100_000_000_000),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_project_approximate_range_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProjectApproximateRangePayloadOverrides;

/// Builds valid [`ProjectApproximateRangePayload`], handing all borrowed inputs in field order ahead of `overrides`.
pub fn build_project_approximate_range_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    projection_matrix: &'a AbdlopProjectionMatrix,
    witness_vector: &'a [SignedPolynomial],
    mask_ye: &'a [SignedPolynomial],
    _overrides: ProjectApproximateRangePayloadOverrides,
) -> ProjectApproximateRangePayload<'a> {
    ProjectApproximateRangePayload {
        seed,
        domain_tag,
        projection_matrix,
        witness_vector,
        mask_ye,
    }
}

/// Optional field overrides for [`build_project_approximate_range_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectApproximateRangeSuccessReturnOverrides {
    /// Optional replacement `projected_response`.
    pub projected_response: Option<Vec<SignedPolynomial>>,
}

/// Builds valid [`ProjectApproximateRangeSuccessReturn`].
pub fn build_project_approximate_range_success_return(
    overrides: ProjectApproximateRangeSuccessReturnOverrides,
) -> ProjectApproximateRangeSuccessReturn {
    ProjectApproximateRangeSuccessReturn {
        projected_response: overrides.projected_response.unwrap_or_else(|| {
            vec![build_signed_polynomial(
                SignedPolynomialConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_verify_approximate_range_bound_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyApproximateRangeBoundParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `projection_rows` (`degree.degree()` by default).
    pub projection_rows: Option<usize>,
    /// Optional replacement `max_projection_l2_squared` (`100_000_000_000` by default).
    pub max_projection_l2_squared: Option<u128>,
}

/// Builds valid [`VerifyApproximateRangeBoundParams`].
pub fn build_verify_approximate_range_bound_params(
    overrides: VerifyApproximateRangeBoundParamsOverrides,
) -> VerifyApproximateRangeBoundParams {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    VerifyApproximateRangeBoundParams {
        degree,
        projection_rows: overrides.projection_rows.unwrap_or_else(|| degree.degree()),
        max_projection_l2_squared: overrides
            .max_projection_l2_squared
            .unwrap_or(100_000_000_000),
    }
}

/// Optional overrides for [`build_verify_approximate_range_bound_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyApproximateRangeBoundPayloadOverrides;

/// Builds valid [`VerifyApproximateRangeBoundPayload`], handing borrowed `projected_response` ahead of `overrides`.
pub fn build_verify_approximate_range_bound_payload<'a>(
    projected_response: &'a [SignedPolynomial],
    _overrides: VerifyApproximateRangeBoundPayloadOverrides,
) -> VerifyApproximateRangeBoundPayload<'a> {
    VerifyApproximateRangeBoundPayload { projected_response }
}

/// Optional field overrides for [`build_verify_approximate_range_bound_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyApproximateRangeBoundSuccessReturnOverrides {
    /// Optional replacement `l2_norm_squared` (`256` by default).
    pub l2_norm_squared: Option<u128>,
}

/// Builds valid [`VerifyApproximateRangeBoundSuccessReturn`].
pub fn build_verify_approximate_range_bound_success_return(
    overrides: VerifyApproximateRangeBoundSuccessReturnOverrides,
) -> VerifyApproximateRangeBoundSuccessReturn {
    VerifyApproximateRangeBoundSuccessReturn {
        l2_norm_squared: overrides.l2_norm_squared.unwrap_or(256),
    }
}

/// Optional field overrides for [`build_pack_trace_garbage_evaluations_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackTraceGarbageEvaluationsParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `garbage_boost_lambda` (`MIN_GARBAGE_BOOST_LAMBDA = 2` by default).
    pub garbage_boost_lambda: Option<usize>,
}

/// Builds valid [`PackTraceGarbageEvaluationsParams`].
pub fn build_pack_trace_garbage_evaluations_params(
    overrides: PackTraceGarbageEvaluationsParamsOverrides,
) -> PackTraceGarbageEvaluationsParams {
    PackTraceGarbageEvaluationsParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        garbage_boost_lambda: overrides
            .garbage_boost_lambda
            .unwrap_or(MIN_GARBAGE_BOOST_LAMBDA),
    }
}

/// Optional overrides for [`build_pack_trace_garbage_evaluations_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTraceGarbageEvaluationsPayloadOverrides;

/// Builds valid [`PackTraceGarbageEvaluationsPayload`], handing borrowed `garbage_masks` and `aggregated_pairs` ahead of `overrides`.
pub fn build_pack_trace_garbage_evaluations_payload<'a>(
    garbage_masks: &'a [AbdlopRingElement],
    aggregated_pairs: &'a [AbdlopRingElement],
    _overrides: PackTraceGarbageEvaluationsPayloadOverrides,
) -> PackTraceGarbageEvaluationsPayload<'a> {
    PackTraceGarbageEvaluationsPayload {
        garbage_masks,
        aggregated_pairs,
    }
}

/// Optional field overrides for [`build_pack_trace_garbage_evaluations_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackTraceGarbageEvaluationsSuccessReturnOverrides {
    /// Optional replacement `packed_evaluations`.
    pub packed_evaluations: Option<Vec<AbdlopRingElement>>,
}

/// Builds valid [`PackTraceGarbageEvaluationsSuccessReturn`].
pub fn build_pack_trace_garbage_evaluations_success_return(
    overrides: PackTraceGarbageEvaluationsSuccessReturnOverrides,
) -> PackTraceGarbageEvaluationsSuccessReturn {
    PackTraceGarbageEvaluationsSuccessReturn {
        packed_evaluations: overrides.packed_evaluations.unwrap_or_else(|| {
            vec![build_abdlop_ring_element(
                AbdlopRingElementConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_verify_trace_garbage_vanishing_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyTraceGarbageVanishingParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `garbage_boost_lambda` (`MIN_GARBAGE_BOOST_LAMBDA = 2` by default).
    pub garbage_boost_lambda: Option<usize>,
}

/// Builds valid [`VerifyTraceGarbageVanishingParams`].
pub fn build_verify_trace_garbage_vanishing_params(
    overrides: VerifyTraceGarbageVanishingParamsOverrides,
) -> VerifyTraceGarbageVanishingParams {
    VerifyTraceGarbageVanishingParams {
        modulus_ring: overrides.modulus_ring.unwrap_or_else(|| {
            build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
        }),
        garbage_boost_lambda: overrides
            .garbage_boost_lambda
            .unwrap_or(MIN_GARBAGE_BOOST_LAMBDA),
    }
}

/// Optional overrides for [`build_verify_trace_garbage_vanishing_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTraceGarbageVanishingPayloadOverrides;

/// Builds valid [`VerifyTraceGarbageVanishingPayload`], handing borrowed `packed_evaluations` ahead of `overrides`.
pub fn build_verify_trace_garbage_vanishing_payload<'a>(
    packed_evaluations: &'a [AbdlopRingElement],
    _overrides: VerifyTraceGarbageVanishingPayloadOverrides,
) -> VerifyTraceGarbageVanishingPayload<'a> {
    VerifyTraceGarbageVanishingPayload { packed_evaluations }
}

/// Optional field overrides for [`build_verify_trace_garbage_vanishing_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTraceGarbageVanishingSuccessReturnOverrides {
    /// Optional replacement `verified_pair_count` (`1` by default).
    pub verified_pair_count: Option<usize>,
}

/// Builds valid [`VerifyTraceGarbageVanishingSuccessReturn`].
pub fn build_verify_trace_garbage_vanishing_success_return(
    overrides: VerifyTraceGarbageVanishingSuccessReturnOverrides,
) -> VerifyTraceGarbageVanishingSuccessReturn {
    VerifyTraceGarbageVanishingSuccessReturn {
        verified_pair_count: overrides.verified_pair_count.unwrap_or(1),
    }
}
