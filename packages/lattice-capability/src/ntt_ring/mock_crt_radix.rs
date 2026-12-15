//! Test-support `Overrides` and `build_*` builders for composite CRT, isometric `D256 ↔ D128` subring, balanced
//! radix-`2^{18}`, and exact integer norm operation types.

#![allow(clippy::expect_used)]

use super::interface::{
    CompositeCrtRingDescriptor, CrtRingPolynomial, CyclotomicDegree, E77_SET1_Q,
    PrimeRingDescriptor, RING_DEGREE_PRIMARY, Radix2Pow18Split, SignedPolynomial,
};
use super::interface_ops::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtEmbedSignedSuccessReturn, CrtMultiplyParams,
    CrtMultiplyPayload, CrtMultiplySuccessReturn, CrtReconstructCenteredParams,
    CrtReconstructCenteredPayload, CrtReconstructCenteredSuccessReturn, DecomposeRadix2Pow18Params,
    DecomposeRadix2Pow18Payload, DecomposeRadix2Pow18SuccessReturn, JoinD128ToD256Params,
    JoinD128ToD256Payload, JoinD128ToD256SuccessReturn, RecombineRadix2Pow18Params,
    RecombineRadix2Pow18Payload, RecombineRadix2Pow18SuccessReturn, SplitD256ToD128Params,
    SplitD256ToD128Payload, SplitD256ToD128SuccessReturn,
};
use super::interface_packing::{
    CheckNormBoundsParams, CheckNormBoundsPayload, CheckNormBoundsSuccessReturn,
    PolynomialNormsParams, PolynomialNormsPayload, PolynomialNormsSuccessReturn, VectorNormsParams,
    VectorNormsPayload, VectorNormsSuccessReturn,
};
use super::mock::{
    CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtRingPolynomialConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    Radix2Pow18SplitOverrides, SignedPolynomialConstructorParamsOverrides,
    build_composite_crt_ring_descriptor, build_crt_ring_polynomial, build_prime_ring_descriptor,
    build_radix_2_pow_18_split, build_signed_polynomial,
};

/// Optional overrides for [`build_crt_embed_signed_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtEmbedSignedParamsOverrides {
    /// Optional replacement `crt_ring`.
    pub crt_ring: Option<CompositeCrtRingDescriptor>,
}

/// Builds [`CrtEmbedSignedParams`].
pub fn build_crt_embed_signed_params(
    overrides: CrtEmbedSignedParamsOverrides,
) -> CrtEmbedSignedParams {
    CrtEmbedSignedParams {
        crt_ring: overrides.crt_ring.unwrap_or_else(|| {
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_crt_embed_signed_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CrtEmbedSignedPayloadOverrides;

/// Builds [`CrtEmbedSignedPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_crt_embed_signed_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: CrtEmbedSignedPayloadOverrides,
) -> CrtEmbedSignedPayload<'a> {
    CrtEmbedSignedPayload { polynomial }
}

/// Optional overrides for [`build_crt_embed_signed_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtEmbedSignedSuccessReturnOverrides {
    /// Optional replacement `crt_polynomial`.
    pub crt_polynomial: Option<CrtRingPolynomial>,
}

/// Builds [`CrtEmbedSignedSuccessReturn`].
pub fn build_crt_embed_signed_success_return(
    overrides: CrtEmbedSignedSuccessReturnOverrides,
) -> CrtEmbedSignedSuccessReturn {
    CrtEmbedSignedSuccessReturn {
        crt_polynomial: overrides.crt_polynomial.unwrap_or_else(|| {
            build_crt_ring_polynomial(CrtRingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_crt_multiply_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtMultiplyParamsOverrides {
    /// Optional replacement `crt_ring`.
    pub crt_ring: Option<CompositeCrtRingDescriptor>,
}

/// Builds [`CrtMultiplyParams`].
pub fn build_crt_multiply_params(overrides: CrtMultiplyParamsOverrides) -> CrtMultiplyParams {
    CrtMultiplyParams {
        crt_ring: overrides.crt_ring.unwrap_or_else(|| {
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_crt_multiply_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CrtMultiplyPayloadOverrides;

/// Builds [`CrtMultiplyPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_crt_multiply_payload<'a>(
    lhs: &'a CrtRingPolynomial,
    rhs: &'a CrtRingPolynomial,
    _overrides: CrtMultiplyPayloadOverrides,
) -> CrtMultiplyPayload<'a> {
    CrtMultiplyPayload { lhs, rhs }
}

/// Optional overrides for [`build_crt_multiply_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtMultiplySuccessReturnOverrides {
    /// Optional replacement `product`.
    pub product: Option<CrtRingPolynomial>,
}

/// Builds [`CrtMultiplySuccessReturn`].
pub fn build_crt_multiply_success_return(
    overrides: CrtMultiplySuccessReturnOverrides,
) -> CrtMultiplySuccessReturn {
    CrtMultiplySuccessReturn {
        product: overrides.product.unwrap_or_else(|| {
            build_crt_ring_polynomial(CrtRingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_crt_reconstruct_centered_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtReconstructCenteredParamsOverrides {
    /// Optional replacement `crt_ring`.
    pub crt_ring: Option<CompositeCrtRingDescriptor>,
}

/// Builds [`CrtReconstructCenteredParams`].
pub fn build_crt_reconstruct_centered_params(
    overrides: CrtReconstructCenteredParamsOverrides,
) -> CrtReconstructCenteredParams {
    CrtReconstructCenteredParams {
        crt_ring: overrides.crt_ring.unwrap_or_else(|| {
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_crt_reconstruct_centered_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CrtReconstructCenteredPayloadOverrides;

/// Builds [`CrtReconstructCenteredPayload`], taking borrowed `crt_polynomial` ahead of `overrides`.
pub fn build_crt_reconstruct_centered_payload<'a>(
    crt_polynomial: &'a CrtRingPolynomial,
    _overrides: CrtReconstructCenteredPayloadOverrides,
) -> CrtReconstructCenteredPayload<'a> {
    CrtReconstructCenteredPayload { crt_polynomial }
}

/// Optional overrides for [`build_crt_reconstruct_centered_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtReconstructCenteredSuccessReturnOverrides {
    /// Optional replacement `centered_coefficients`.
    pub centered_coefficients: Option<Vec<i128>>,
}

/// Builds [`CrtReconstructCenteredSuccessReturn`].
pub fn build_crt_reconstruct_centered_success_return(
    overrides: CrtReconstructCenteredSuccessReturnOverrides,
) -> CrtReconstructCenteredSuccessReturn {
    CrtReconstructCenteredSuccessReturn {
        centered_coefficients: overrides
            .centered_coefficients
            .unwrap_or_else(|| vec![0_i128; RING_DEGREE_PRIMARY]),
    }
}

/// Optional overrides for [`build_split_d256_to_d128_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SplitD256ToD128ParamsOverrides;

/// Builds [`SplitD256ToD128Params`].
pub fn build_split_d256_to_d128_params(
    _overrides: SplitD256ToD128ParamsOverrides,
) -> SplitD256ToD128Params {
    SplitD256ToD128Params
}

/// Optional overrides for [`build_split_d256_to_d128_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitD256ToD128PayloadOverrides;

/// Builds [`SplitD256ToD128Payload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_split_d256_to_d128_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: SplitD256ToD128PayloadOverrides,
) -> SplitD256ToD128Payload<'a> {
    SplitD256ToD128Payload { polynomial }
}

/// Optional overrides for [`build_split_d256_to_d128_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitD256ToD128SuccessReturnOverrides {
    /// Optional replacement `even_half`.
    pub even_half: Option<SignedPolynomial>,
    /// Optional replacement `odd_half`.
    pub odd_half: Option<SignedPolynomial>,
}

/// Builds [`SplitD256ToD128SuccessReturn`].
pub fn build_split_d256_to_d128_success_return(
    overrides: SplitD256ToD128SuccessReturnOverrides,
) -> SplitD256ToD128SuccessReturn {
    SplitD256ToD128SuccessReturn {
        even_half: overrides.even_half.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficients: None,
            })
        }),
        odd_half: overrides.odd_half.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficients: None,
            })
        }),
    }
}

/// Optional overrides for [`build_join_d128_to_d256_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct JoinD128ToD256ParamsOverrides;

/// Builds [`JoinD128ToD256Params`].
pub fn build_join_d128_to_d256_params(
    _overrides: JoinD128ToD256ParamsOverrides,
) -> JoinD128ToD256Params {
    JoinD128ToD256Params
}

/// Optional overrides for [`build_join_d128_to_d256_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JoinD128ToD256PayloadOverrides;

/// Builds [`JoinD128ToD256Payload`], taking borrowed `even_half` and `odd_half` ahead of `overrides`.
pub fn build_join_d128_to_d256_payload<'a>(
    even_half: &'a SignedPolynomial,
    odd_half: &'a SignedPolynomial,
    _overrides: JoinD128ToD256PayloadOverrides,
) -> JoinD128ToD256Payload<'a> {
    JoinD128ToD256Payload {
        even_half,
        odd_half,
    }
}

/// Optional overrides for [`build_join_d128_to_d256_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinD128ToD256SuccessReturnOverrides {
    /// Optional replacement `combined`.
    pub combined: Option<SignedPolynomial>,
}

/// Builds [`JoinD128ToD256SuccessReturn`].
pub fn build_join_d128_to_d256_success_return(
    overrides: JoinD128ToD256SuccessReturnOverrides,
) -> JoinD128ToD256SuccessReturn {
    JoinD128ToD256SuccessReturn {
        combined: overrides.combined.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_decompose_radix_2_pow_18_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18ParamsOverrides {
    /// Optional replacement `target_ring`.
    pub target_ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `limb_count` (`3` by default).
    pub limb_count: Option<usize>,
}

/// Builds [`DecomposeRadix2Pow18Params`].
pub fn build_decompose_radix_2_pow_18_params(
    overrides: DecomposeRadix2Pow18ParamsOverrides,
) -> DecomposeRadix2Pow18Params {
    DecomposeRadix2Pow18Params {
        target_ring: overrides.target_ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            })
        }),
        limb_count: overrides.limb_count.unwrap_or(3),
    }
}

/// Optional overrides for [`build_decompose_radix_2_pow_18_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18PayloadOverrides;

/// Builds [`DecomposeRadix2Pow18Payload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_decompose_radix_2_pow_18_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: DecomposeRadix2Pow18PayloadOverrides,
) -> DecomposeRadix2Pow18Payload<'a> {
    DecomposeRadix2Pow18Payload { polynomial }
}

/// Optional overrides for [`build_decompose_radix_2_pow_18_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18SuccessReturnOverrides {
    /// Optional replacement `split`.
    pub split: Option<Radix2Pow18Split>,
}

/// Builds [`DecomposeRadix2Pow18SuccessReturn`].
pub fn build_decompose_radix_2_pow_18_success_return(
    overrides: DecomposeRadix2Pow18SuccessReturnOverrides,
) -> DecomposeRadix2Pow18SuccessReturn {
    DecomposeRadix2Pow18SuccessReturn {
        split: overrides
            .split
            .unwrap_or_else(|| build_radix_2_pow_18_split(Radix2Pow18SplitOverrides::default())),
    }
}

/// Optional overrides for [`build_recombine_radix_2_pow_18_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecombineRadix2Pow18ParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`RecombineRadix2Pow18Params`].
pub fn build_recombine_radix_2_pow_18_params(
    overrides: RecombineRadix2Pow18ParamsOverrides,
) -> RecombineRadix2Pow18Params {
    RecombineRadix2Pow18Params {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Subring128),
    }
}

/// Optional overrides for [`build_recombine_radix_2_pow_18_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecombineRadix2Pow18PayloadOverrides;

/// Builds [`RecombineRadix2Pow18Payload`], taking borrowed `signed_limbs` ahead of `overrides`.
pub fn build_recombine_radix_2_pow_18_payload<'a>(
    signed_limbs: &'a [SignedPolynomial],
    _overrides: RecombineRadix2Pow18PayloadOverrides,
) -> RecombineRadix2Pow18Payload<'a> {
    RecombineRadix2Pow18Payload { signed_limbs }
}

/// Optional overrides for [`build_recombine_radix_2_pow_18_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecombineRadix2Pow18SuccessReturnOverrides {
    /// Optional replacement `recombined`.
    pub recombined: Option<SignedPolynomial>,
}

/// Builds [`RecombineRadix2Pow18SuccessReturn`].
pub fn build_recombine_radix_2_pow_18_success_return(
    overrides: RecombineRadix2Pow18SuccessReturnOverrides,
) -> RecombineRadix2Pow18SuccessReturn {
    RecombineRadix2Pow18SuccessReturn {
        recombined: overrides.recombined.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficients: None,
            })
        }),
    }
}

/// Optional overrides for [`build_polynomial_norms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PolynomialNormsParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`PolynomialNormsParams`].
pub fn build_polynomial_norms_params(
    overrides: PolynomialNormsParamsOverrides,
) -> PolynomialNormsParams {
    PolynomialNormsParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_polynomial_norms_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolynomialNormsPayloadOverrides;

/// Builds [`PolynomialNormsPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_polynomial_norms_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: PolynomialNormsPayloadOverrides,
) -> PolynomialNormsPayload<'a> {
    PolynomialNormsPayload { polynomial }
}

/// Optional overrides for [`build_polynomial_norms_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PolynomialNormsSuccessReturnOverrides {
    /// Optional replacement `linf_norm`.
    pub linf_norm: Option<u64>,
    /// Optional replacement `l2_norm_squared`.
    pub l2_norm_squared: Option<u128>,
}

/// Builds [`PolynomialNormsSuccessReturn`].
pub fn build_polynomial_norms_success_return(
    overrides: PolynomialNormsSuccessReturnOverrides,
) -> PolynomialNormsSuccessReturn {
    PolynomialNormsSuccessReturn {
        linf_norm: overrides.linf_norm.unwrap_or(7),
        l2_norm_squared: overrides.l2_norm_squared.unwrap_or(5_120),
    }
}

/// Optional overrides for [`build_vector_norms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VectorNormsParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`VectorNormsParams`].
pub fn build_vector_norms_params(overrides: VectorNormsParamsOverrides) -> VectorNormsParams {
    VectorNormsParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_vector_norms_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VectorNormsPayloadOverrides;

/// Builds [`VectorNormsPayload`], taking borrowed `polynomials` ahead of `overrides`.
pub fn build_vector_norms_payload<'a>(
    polynomials: &'a [SignedPolynomial],
    _overrides: VectorNormsPayloadOverrides,
) -> VectorNormsPayload<'a> {
    VectorNormsPayload { polynomials }
}

/// Optional overrides for [`build_vector_norms_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VectorNormsSuccessReturnOverrides {
    /// Optional replacement `linf_norm`.
    pub linf_norm: Option<u64>,
    /// Optional replacement `l2_norm_squared`.
    pub l2_norm_squared: Option<u128>,
}

/// Builds [`VectorNormsSuccessReturn`].
pub fn build_vector_norms_success_return(
    overrides: VectorNormsSuccessReturnOverrides,
) -> VectorNormsSuccessReturn {
    VectorNormsSuccessReturn {
        linf_norm: overrides.linf_norm.unwrap_or(7),
        l2_norm_squared: overrides.l2_norm_squared.unwrap_or(5_120),
    }
}

/// Optional overrides for [`build_check_norm_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckNormBoundsParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `max_linf`.
    pub max_linf: Option<u64>,
    /// Optional replacement `max_l2_squared`.
    pub max_l2_squared: Option<u128>,
}

/// Builds [`CheckNormBoundsParams`].
pub fn build_check_norm_bounds_params(
    overrides: CheckNormBoundsParamsOverrides,
) -> CheckNormBoundsParams {
    CheckNormBoundsParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        max_linf: overrides.max_linf.unwrap_or(64),
        max_l2_squared: overrides.max_l2_squared.unwrap_or(1_048_576),
    }
}

/// Optional overrides for [`build_check_norm_bounds_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckNormBoundsPayloadOverrides;

/// Builds [`CheckNormBoundsPayload`], taking borrowed `polynomials` ahead of `overrides`.
pub fn build_check_norm_bounds_payload<'a>(
    polynomials: &'a [SignedPolynomial],
    _overrides: CheckNormBoundsPayloadOverrides,
) -> CheckNormBoundsPayload<'a> {
    CheckNormBoundsPayload { polynomials }
}

/// Optional overrides for [`build_check_norm_bounds_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckNormBoundsSuccessReturnOverrides {
    /// Optional replacement `linf_norm`.
    pub linf_norm: Option<u64>,
    /// Optional replacement `l2_norm_squared`.
    pub l2_norm_squared: Option<u128>,
}

/// Builds [`CheckNormBoundsSuccessReturn`].
pub fn build_check_norm_bounds_success_return(
    overrides: CheckNormBoundsSuccessReturnOverrides,
) -> CheckNormBoundsSuccessReturn {
    CheckNormBoundsSuccessReturn {
        linf_norm: overrides.linf_norm.unwrap_or(7),
        l2_norm_squared: overrides.l2_norm_squared.unwrap_or(5_120),
    }
}
