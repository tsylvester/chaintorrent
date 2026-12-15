//! Test-support `Overrides` and `build_*` builders for incomplete negacyclic NTT and `multiply_polynomials`
//! operation types.

#![allow(clippy::expect_used)]

use super::interface::{NttPolynomial, PrimeRingDescriptor, RingPolynomial};
use super::interface_ops::{
    NttAddParams, NttAddPayload, NttAddSuccessReturn, NttForwardParams, NttForwardPayload,
    NttForwardSuccessReturn, NttInnerProductParams, NttInnerProductPayload,
    NttInnerProductSuccessReturn, NttInverseParams, NttInversePayload, NttInverseSuccessReturn,
    NttPointwiseMulParams, NttPointwiseMulPayload, NttPointwiseMulSuccessReturn,
    RingMultiplyParams, RingMultiplyPayload, RingMultiplySuccessReturn,
};
use super::mock::{
    NttPolynomialOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, build_ntt_polynomial, build_prime_ring_descriptor,
    build_ring_polynomial,
};
pub use super::mock_crt_radix::{
    CrtEmbedSignedParamsOverrides, CrtEmbedSignedPayloadOverrides,
    CrtEmbedSignedSuccessReturnOverrides, CrtMultiplyParamsOverrides, CrtMultiplyPayloadOverrides,
    CrtMultiplySuccessReturnOverrides, CrtReconstructCenteredParamsOverrides,
    CrtReconstructCenteredPayloadOverrides, CrtReconstructCenteredSuccessReturnOverrides,
    DecomposeRadix2Pow18ParamsOverrides, DecomposeRadix2Pow18PayloadOverrides,
    DecomposeRadix2Pow18SuccessReturnOverrides, JoinD128ToD256ParamsOverrides,
    JoinD128ToD256PayloadOverrides, JoinD128ToD256SuccessReturnOverrides,
    RecombineRadix2Pow18ParamsOverrides, RecombineRadix2Pow18PayloadOverrides,
    RecombineRadix2Pow18SuccessReturnOverrides, SplitD256ToD128ParamsOverrides,
    SplitD256ToD128PayloadOverrides, SplitD256ToD128SuccessReturnOverrides,
    build_crt_embed_signed_params, build_crt_embed_signed_payload,
    build_crt_embed_signed_success_return, build_crt_multiply_params, build_crt_multiply_payload,
    build_crt_multiply_success_return, build_crt_reconstruct_centered_params,
    build_crt_reconstruct_centered_payload, build_crt_reconstruct_centered_success_return,
    build_decompose_radix_2_pow_18_params, build_decompose_radix_2_pow_18_payload,
    build_decompose_radix_2_pow_18_success_return, build_join_d128_to_d256_params,
    build_join_d128_to_d256_payload, build_join_d128_to_d256_success_return,
    build_recombine_radix_2_pow_18_params, build_recombine_radix_2_pow_18_payload,
    build_recombine_radix_2_pow_18_success_return, build_split_d256_to_d128_params,
    build_split_d256_to_d128_payload, build_split_d256_to_d128_success_return,
};

/// Optional overrides for [`build_ntt_forward_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttForwardParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`NttForwardParams`].
pub fn build_ntt_forward_params(overrides: NttForwardParamsOverrides) -> NttForwardParams {
    NttForwardParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_forward_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NttForwardPayloadOverrides;

/// Builds [`NttForwardPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_ntt_forward_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: NttForwardPayloadOverrides,
) -> NttForwardPayload<'a> {
    NttForwardPayload { polynomial }
}

/// Optional overrides for [`build_ntt_forward_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttForwardSuccessReturnOverrides {
    /// Optional replacement `ntt_polynomial`.
    pub ntt_polynomial: Option<NttPolynomial>,
}

/// Builds [`NttForwardSuccessReturn`].
pub fn build_ntt_forward_success_return(
    overrides: NttForwardSuccessReturnOverrides,
) -> NttForwardSuccessReturn {
    NttForwardSuccessReturn {
        ntt_polynomial: overrides
            .ntt_polynomial
            .unwrap_or_else(|| build_ntt_polynomial(NttPolynomialOverrides::default())),
    }
}

/// Optional overrides for [`build_ntt_inverse_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttInverseParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`NttInverseParams`].
pub fn build_ntt_inverse_params(overrides: NttInverseParamsOverrides) -> NttInverseParams {
    NttInverseParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_inverse_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NttInversePayloadOverrides;

/// Builds [`NttInversePayload`], taking borrowed `ntt_polynomial` ahead of `overrides`.
pub fn build_ntt_inverse_payload<'a>(
    ntt_polynomial: &'a NttPolynomial,
    _overrides: NttInversePayloadOverrides,
) -> NttInversePayload<'a> {
    NttInversePayload { ntt_polynomial }
}

/// Optional overrides for [`build_ntt_inverse_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttInverseSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<RingPolynomial>,
}

/// Builds [`NttInverseSuccessReturn`].
pub fn build_ntt_inverse_success_return(
    overrides: NttInverseSuccessReturnOverrides,
) -> NttInverseSuccessReturn {
    NttInverseSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_add_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttAddParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`NttAddParams`].
pub fn build_ntt_add_params(overrides: NttAddParamsOverrides) -> NttAddParams {
    NttAddParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_add_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NttAddPayloadOverrides;

/// Builds [`NttAddPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_ntt_add_payload<'a>(
    lhs: &'a NttPolynomial,
    rhs: &'a NttPolynomial,
    _overrides: NttAddPayloadOverrides,
) -> NttAddPayload<'a> {
    NttAddPayload { lhs, rhs }
}

/// Optional overrides for [`build_ntt_add_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttAddSuccessReturnOverrides {
    /// Optional replacement `sum`.
    pub sum: Option<NttPolynomial>,
}

/// Builds [`NttAddSuccessReturn`].
pub fn build_ntt_add_success_return(
    overrides: NttAddSuccessReturnOverrides,
) -> NttAddSuccessReturn {
    NttAddSuccessReturn {
        sum: overrides
            .sum
            .unwrap_or_else(|| build_ntt_polynomial(NttPolynomialOverrides::default())),
    }
}

/// Optional overrides for [`build_ntt_pointwise_mul_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttPointwiseMulParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`NttPointwiseMulParams`].
pub fn build_ntt_pointwise_mul_params(
    overrides: NttPointwiseMulParamsOverrides,
) -> NttPointwiseMulParams {
    NttPointwiseMulParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_pointwise_mul_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NttPointwiseMulPayloadOverrides;

/// Builds [`NttPointwiseMulPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_ntt_pointwise_mul_payload<'a>(
    lhs: &'a NttPolynomial,
    rhs: &'a NttPolynomial,
    _overrides: NttPointwiseMulPayloadOverrides,
) -> NttPointwiseMulPayload<'a> {
    NttPointwiseMulPayload { lhs, rhs }
}

/// Optional overrides for [`build_ntt_pointwise_mul_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttPointwiseMulSuccessReturnOverrides {
    /// Optional replacement `product`.
    pub product: Option<NttPolynomial>,
}

/// Builds [`NttPointwiseMulSuccessReturn`].
pub fn build_ntt_pointwise_mul_success_return(
    overrides: NttPointwiseMulSuccessReturnOverrides,
) -> NttPointwiseMulSuccessReturn {
    NttPointwiseMulSuccessReturn {
        product: overrides
            .product
            .unwrap_or_else(|| build_ntt_polynomial(NttPolynomialOverrides::default())),
    }
}

/// Optional overrides for [`build_ntt_inner_product_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttInnerProductParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`NttInnerProductParams`].
pub fn build_ntt_inner_product_params(
    overrides: NttInnerProductParamsOverrides,
) -> NttInnerProductParams {
    NttInnerProductParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ntt_inner_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NttInnerProductPayloadOverrides;

/// Builds [`NttInnerProductPayload`], taking borrowed `lhs` and `rhs` slices ahead of `overrides`.
pub fn build_ntt_inner_product_payload<'a>(
    lhs: &'a [NttPolynomial],
    rhs: &'a [NttPolynomial],
    _overrides: NttInnerProductPayloadOverrides,
) -> NttInnerProductPayload<'a> {
    NttInnerProductPayload { lhs, rhs }
}

/// Optional overrides for [`build_ntt_inner_product_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttInnerProductSuccessReturnOverrides {
    /// Optional replacement `inner_product`.
    pub inner_product: Option<NttPolynomial>,
}

/// Builds [`NttInnerProductSuccessReturn`].
pub fn build_ntt_inner_product_success_return(
    overrides: NttInnerProductSuccessReturnOverrides,
) -> NttInnerProductSuccessReturn {
    NttInnerProductSuccessReturn {
        inner_product: overrides
            .inner_product
            .unwrap_or_else(|| build_ntt_polynomial(NttPolynomialOverrides::default())),
    }
}

/// Optional overrides for [`build_ring_multiply_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingMultiplyParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`RingMultiplyParams`].
pub fn build_ring_multiply_params(overrides: RingMultiplyParamsOverrides) -> RingMultiplyParams {
    RingMultiplyParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_multiply_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingMultiplyPayloadOverrides;

/// Builds [`RingMultiplyPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_ring_multiply_payload<'a>(
    lhs: &'a RingPolynomial,
    rhs: &'a RingPolynomial,
    _overrides: RingMultiplyPayloadOverrides,
) -> RingMultiplyPayload<'a> {
    RingMultiplyPayload { lhs, rhs }
}

/// Optional overrides for [`build_ring_multiply_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingMultiplySuccessReturnOverrides {
    /// Optional replacement `product`.
    pub product: Option<RingPolynomial>,
}

/// Builds [`RingMultiplySuccessReturn`].
pub fn build_ring_multiply_success_return(
    overrides: RingMultiplySuccessReturnOverrides,
) -> RingMultiplySuccessReturn {
    RingMultiplySuccessReturn {
        product: overrides.product.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}
