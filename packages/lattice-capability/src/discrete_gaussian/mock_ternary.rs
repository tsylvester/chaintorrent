//! Test-support `Overrides` and `build_*` builders for centered binomial `CBD_2` and uniform / fixed-weight
//! ternary sampling operation types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::ntt_ring::{
    CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParamsOverrides,
    build_signed_polynomial,
};

use super::interface::BEZOUT_D_TILDE_TERNARY_WEIGHT;
use super::interface_ops::{
    SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload, SampleCbd2PolynomialSuccessReturn,
    SampleCbd2VectorParams, SampleCbd2VectorPayload, SampleCbd2VectorSuccessReturn,
    SampleFixedWeightTernaryPolynomialParams, SampleFixedWeightTernaryPolynomialPayload,
    SampleFixedWeightTernaryPolynomialSuccessReturn, SampleFixedWeightTernaryVectorParams,
    SampleFixedWeightTernaryVectorPayload, SampleFixedWeightTernaryVectorSuccessReturn,
    SampleUniformTernaryPolynomialParams, SampleUniformTernaryPolynomialPayload,
    SampleUniformTernaryPolynomialSuccessReturn, SampleUniformTernaryVectorParams,
    SampleUniformTernaryVectorPayload, SampleUniformTernaryVectorSuccessReturn,
};

fn default_bounded_polynomial(degree: CyclotomicDegree, bound_val: i64) -> SignedPolynomial {
    let coeffs = (0..degree.degree())
        .map(|idx| match idx % 3 {
            0 => bound_val,
            1 => 0_i64,
            _ => bound_val.saturating_neg(),
        })
        .collect();
    build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(coeffs),
    })
}

/// Optional overrides for [`build_sample_cbd2_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCbd2PolynomialParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleCbd2PolynomialParams`].
pub fn build_sample_cbd2_polynomial_params(
    overrides: SampleCbd2PolynomialParamsOverrides,
) -> SampleCbd2PolynomialParams {
    SampleCbd2PolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_cbd2_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCbd2PolynomialPayloadOverrides;

/// Builds [`SampleCbd2PolynomialPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_cbd2_polynomial_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleCbd2PolynomialPayloadOverrides,
) -> SampleCbd2PolynomialPayload<'a> {
    SampleCbd2PolynomialPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_cbd2_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleCbd2PolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`SampleCbd2PolynomialSuccessReturn`].
pub fn build_sample_cbd2_polynomial_success_return(
    overrides: SampleCbd2PolynomialSuccessReturnOverrides,
) -> SampleCbd2PolynomialSuccessReturn {
    SampleCbd2PolynomialSuccessReturn {
        polynomial: overrides
            .polynomial
            .unwrap_or_else(|| default_bounded_polynomial(CyclotomicDegree::Primary256, 2)),
    }
}

/// Optional overrides for [`build_sample_cbd2_vector_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCbd2VectorParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `polynomial_count` (`2` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleCbd2VectorParams`].
pub fn build_sample_cbd2_vector_params(
    overrides: SampleCbd2VectorParamsOverrides,
) -> SampleCbd2VectorParams {
    SampleCbd2VectorParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        polynomial_count: overrides.polynomial_count.unwrap_or(2),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_cbd2_vector_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCbd2VectorPayloadOverrides;

/// Builds [`SampleCbd2VectorPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_cbd2_vector_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleCbd2VectorPayloadOverrides,
) -> SampleCbd2VectorPayload<'a> {
    SampleCbd2VectorPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_cbd2_vector_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleCbd2VectorSuccessReturnOverrides {
    /// Optional replacement `polynomials`.
    pub polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds [`SampleCbd2VectorSuccessReturn`].
pub fn build_sample_cbd2_vector_success_return(
    overrides: SampleCbd2VectorSuccessReturnOverrides,
) -> SampleCbd2VectorSuccessReturn {
    SampleCbd2VectorSuccessReturn {
        polynomials: overrides.polynomials.unwrap_or_else(|| {
            vec![
                default_bounded_polynomial(CyclotomicDegree::Primary256, 2),
                default_bounded_polynomial(CyclotomicDegree::Primary256, 2),
            ]
        }),
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryPolynomialParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleUniformTernaryPolynomialParams`].
pub fn build_sample_uniform_ternary_polynomial_params(
    overrides: SampleUniformTernaryPolynomialParamsOverrides,
) -> SampleUniformTernaryPolynomialParams {
    SampleUniformTernaryPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryPolynomialPayloadOverrides;

/// Builds [`SampleUniformTernaryPolynomialPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_uniform_ternary_polynomial_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleUniformTernaryPolynomialPayloadOverrides,
) -> SampleUniformTernaryPolynomialPayload<'a> {
    SampleUniformTernaryPolynomialPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleUniformTernaryPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`SampleUniformTernaryPolynomialSuccessReturn`].
pub fn build_sample_uniform_ternary_polynomial_success_return(
    overrides: SampleUniformTernaryPolynomialSuccessReturnOverrides,
) -> SampleUniformTernaryPolynomialSuccessReturn {
    SampleUniformTernaryPolynomialSuccessReturn {
        polynomial: overrides
            .polynomial
            .unwrap_or_else(|| default_bounded_polynomial(CyclotomicDegree::Primary256, 1)),
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_vector_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryVectorParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `polynomial_count` (`2` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleUniformTernaryVectorParams`].
pub fn build_sample_uniform_ternary_vector_params(
    overrides: SampleUniformTernaryVectorParamsOverrides,
) -> SampleUniformTernaryVectorParams {
    SampleUniformTernaryVectorParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        polynomial_count: overrides.polynomial_count.unwrap_or(2),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_vector_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleUniformTernaryVectorPayloadOverrides;

/// Builds [`SampleUniformTernaryVectorPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_uniform_ternary_vector_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleUniformTernaryVectorPayloadOverrides,
) -> SampleUniformTernaryVectorPayload<'a> {
    SampleUniformTernaryVectorPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_uniform_ternary_vector_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleUniformTernaryVectorSuccessReturnOverrides {
    /// Optional replacement `polynomials`.
    pub polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds [`SampleUniformTernaryVectorSuccessReturn`].
pub fn build_sample_uniform_ternary_vector_success_return(
    overrides: SampleUniformTernaryVectorSuccessReturnOverrides,
) -> SampleUniformTernaryVectorSuccessReturn {
    SampleUniformTernaryVectorSuccessReturn {
        polynomials: overrides.polynomials.unwrap_or_else(|| {
            vec![
                default_bounded_polynomial(CyclotomicDegree::Primary256, 1),
                default_bounded_polynomial(CyclotomicDegree::Primary256, 1),
            ]
        }),
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryPolynomialParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `ternary_weight` (`BEZOUT_D_TILDE_TERNARY_WEIGHT = 8` by default).
    pub ternary_weight: Option<usize>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleFixedWeightTernaryPolynomialParams`].
pub fn build_sample_fixed_weight_ternary_polynomial_params(
    overrides: SampleFixedWeightTernaryPolynomialParamsOverrides,
) -> SampleFixedWeightTernaryPolynomialParams {
    SampleFixedWeightTernaryPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        ternary_weight: overrides
            .ternary_weight
            .unwrap_or(BEZOUT_D_TILDE_TERNARY_WEIGHT),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryPolynomialPayloadOverrides;

/// Builds [`SampleFixedWeightTernaryPolynomialPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_fixed_weight_ternary_polynomial_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleFixedWeightTernaryPolynomialPayloadOverrides,
) -> SampleFixedWeightTernaryPolynomialPayload<'a> {
    SampleFixedWeightTernaryPolynomialPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleFixedWeightTernaryPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`SampleFixedWeightTernaryPolynomialSuccessReturn`].
pub fn build_sample_fixed_weight_ternary_polynomial_success_return(
    overrides: SampleFixedWeightTernaryPolynomialSuccessReturnOverrides,
) -> SampleFixedWeightTernaryPolynomialSuccessReturn {
    SampleFixedWeightTernaryPolynomialSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            let mut coeffs = vec![0_i64; CyclotomicDegree::Primary256.degree()];
            for (idx, slot) in coeffs
                .iter_mut()
                .take(BEZOUT_D_TILDE_TERNARY_WEIGHT)
                .enumerate()
            {
                *slot = if idx % 2 == 0 { 1 } else { -1 };
            }
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                coefficients: Some(coeffs),
            })
        }),
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_vector_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryVectorParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `ternary_weight` (`BEZOUT_D_TILDE_TERNARY_WEIGHT = 8` by default).
    pub ternary_weight: Option<usize>,
    /// Optional replacement `polynomial_count` (`2` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleFixedWeightTernaryVectorParams`].
pub fn build_sample_fixed_weight_ternary_vector_params(
    overrides: SampleFixedWeightTernaryVectorParamsOverrides,
) -> SampleFixedWeightTernaryVectorParams {
    SampleFixedWeightTernaryVectorParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        ternary_weight: overrides
            .ternary_weight
            .unwrap_or(BEZOUT_D_TILDE_TERNARY_WEIGHT),
        polynomial_count: overrides.polynomial_count.unwrap_or(2),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_vector_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleFixedWeightTernaryVectorPayloadOverrides;

/// Builds [`SampleFixedWeightTernaryVectorPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_fixed_weight_ternary_vector_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleFixedWeightTernaryVectorPayloadOverrides,
) -> SampleFixedWeightTernaryVectorPayload<'a> {
    SampleFixedWeightTernaryVectorPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_fixed_weight_ternary_vector_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleFixedWeightTernaryVectorSuccessReturnOverrides {
    /// Optional replacement `polynomials`.
    pub polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds [`SampleFixedWeightTernaryVectorSuccessReturn`].
pub fn build_sample_fixed_weight_ternary_vector_success_return(
    overrides: SampleFixedWeightTernaryVectorSuccessReturnOverrides,
) -> SampleFixedWeightTernaryVectorSuccessReturn {
    SampleFixedWeightTernaryVectorSuccessReturn {
        polynomials: overrides.polynomials.unwrap_or_else(|| {
            let single = build_sample_fixed_weight_ternary_polynomial_success_return(
                SampleFixedWeightTernaryPolynomialSuccessReturnOverrides::default(),
            )
            .polynomial;
            vec![single.clone(), single]
        }),
    }
}
