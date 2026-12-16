//! Test-support `Overrides` and `build_*` builders for zero-centered discrete Gaussian and 1D integer coset
//! sampling operation types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::ntt_ring::{
    CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParamsOverrides,
    build_signed_polynomial,
};

use super::interface::{
    C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR, CosetScalarSample,
    CosetScalarSamples, GaussianWidth, RationalCosetCenter,
};
use super::interface_ops::{
    SampleCosetPolynomialParams, SampleCosetPolynomialPayload, SampleCosetPolynomialSuccessReturn,
    SampleCosetScalarParams, SampleCosetScalarPayload, SampleCosetScalarSuccessReturn,
    SampleCosetScalarsParams, SampleCosetScalarsPayload, SampleCosetScalarsSuccessReturn,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
    SampleGaussianPolynomialSuccessReturn, SampleGaussianVectorParams, SampleGaussianVectorPayload,
    SampleGaussianVectorSuccessReturn,
};
use super::mock::{
    CosetScalarSampleConstructorParamsOverrides, CosetScalarSamplesConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, build_coset_scalar_sample, build_coset_scalar_samples,
    build_gaussian_width,
};

/// Optional overrides for [`build_sample_gaussian_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleGaussianPolynomialParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `width` (`3 / 2 = 1.5` by default).
    pub width: Option<GaussianWidth>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleGaussianPolynomialParams`].
pub fn build_sample_gaussian_polynomial_params(
    overrides: SampleGaussianPolynomialParamsOverrides,
) -> SampleGaussianPolynomialParams {
    SampleGaussianPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides::default())
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_gaussian_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleGaussianPolynomialPayloadOverrides;

/// Builds [`SampleGaussianPolynomialPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_gaussian_polynomial_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleGaussianPolynomialPayloadOverrides,
) -> SampleGaussianPolynomialPayload<'a> {
    SampleGaussianPolynomialPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_gaussian_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleGaussianPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`SampleGaussianPolynomialSuccessReturn`].
pub fn build_sample_gaussian_polynomial_success_return(
    overrides: SampleGaussianPolynomialSuccessReturnOverrides,
) -> SampleGaussianPolynomialSuccessReturn {
    SampleGaussianPolynomialSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_sample_gaussian_vector_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleGaussianVectorParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `width` (`3 / 2 = 1.5` by default).
    pub width: Option<GaussianWidth>,
    /// Optional replacement `polynomial_count` (`2` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleGaussianVectorParams`].
pub fn build_sample_gaussian_vector_params(
    overrides: SampleGaussianVectorParamsOverrides,
) -> SampleGaussianVectorParams {
    SampleGaussianVectorParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides::default())
        }),
        polynomial_count: overrides.polynomial_count.unwrap_or(2),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_gaussian_vector_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleGaussianVectorPayloadOverrides;

/// Builds [`SampleGaussianVectorPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_sample_gaussian_vector_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleGaussianVectorPayloadOverrides,
) -> SampleGaussianVectorPayload<'a> {
    SampleGaussianVectorPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_gaussian_vector_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleGaussianVectorSuccessReturnOverrides {
    /// Optional replacement `polynomials`.
    pub polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds [`SampleGaussianVectorSuccessReturn`].
pub fn build_sample_gaussian_vector_success_return(
    overrides: SampleGaussianVectorSuccessReturnOverrides,
) -> SampleGaussianVectorSuccessReturn {
    SampleGaussianVectorSuccessReturn {
        polynomials: overrides.polynomials.unwrap_or_else(|| {
            vec![
                build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default()),
                build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default()),
            ]
        }),
    }
}

/// Optional overrides for [`build_sample_coset_scalar_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarParamsOverrides {
    /// Optional replacement `width` (`9 / 2 = 4.5` by default).
    pub width: Option<GaussianWidth>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleCosetScalarParams`].
pub fn build_sample_coset_scalar_params(
    overrides: SampleCosetScalarParamsOverrides,
) -> SampleCosetScalarParams {
    SampleCosetScalarParams {
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
                denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
            })
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_coset_scalar_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarPayloadOverrides;

/// Builds [`SampleCosetScalarPayload`], taking borrowed `seed`, `domain_tag`, `transcript_context`, and `coset_center` in field order ahead of `overrides`.
pub fn build_sample_coset_scalar_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    coset_center: &'a RationalCosetCenter,
    _overrides: SampleCosetScalarPayloadOverrides,
) -> SampleCosetScalarPayload<'a> {
    SampleCosetScalarPayload {
        seed,
        domain_tag,
        transcript_context,
        coset_center,
    }
}

/// Optional overrides for [`build_sample_coset_scalar_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleCosetScalarSuccessReturnOverrides {
    /// Optional replacement `sample`.
    pub sample: Option<CosetScalarSample>,
}

/// Builds [`SampleCosetScalarSuccessReturn`].
pub fn build_sample_coset_scalar_success_return(
    overrides: SampleCosetScalarSuccessReturnOverrides,
) -> SampleCosetScalarSuccessReturn {
    SampleCosetScalarSuccessReturn {
        sample: overrides.sample.unwrap_or_else(|| {
            build_coset_scalar_sample(CosetScalarSampleConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_sample_coset_scalars_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarsParamsOverrides {
    /// Optional replacement `width` (`9 / 2 = 4.5` by default).
    pub width: Option<GaussianWidth>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleCosetScalarsParams`].
pub fn build_sample_coset_scalars_params(
    overrides: SampleCosetScalarsParamsOverrides,
) -> SampleCosetScalarsParams {
    SampleCosetScalarsParams {
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
                denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
            })
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_coset_scalars_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetScalarsPayloadOverrides;

/// Builds [`SampleCosetScalarsPayload`], taking borrowed `seed`, `domain_tag`, `transcript_context`, and `coset_centers` in field order ahead of `overrides`.
pub fn build_sample_coset_scalars_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    coset_centers: &'a [RationalCosetCenter],
    _overrides: SampleCosetScalarsPayloadOverrides,
) -> SampleCosetScalarsPayload<'a> {
    SampleCosetScalarsPayload {
        seed,
        domain_tag,
        transcript_context,
        coset_centers,
    }
}

/// Optional overrides for [`build_sample_coset_scalars_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleCosetScalarsSuccessReturnOverrides {
    /// Optional replacement `samples`.
    pub samples: Option<CosetScalarSamples>,
}

/// Builds [`SampleCosetScalarsSuccessReturn`].
pub fn build_sample_coset_scalars_success_return(
    overrides: SampleCosetScalarsSuccessReturnOverrides,
) -> SampleCosetScalarsSuccessReturn {
    SampleCosetScalarsSuccessReturn {
        samples: overrides.samples.unwrap_or_else(|| {
            build_coset_scalar_samples(CosetScalarSamplesConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_sample_coset_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetPolynomialParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `width` (`9 / 2 = 4.5` by default).
    pub width: Option<GaussianWidth>,
    /// Optional replacement `stream_counter` (`0` by default).
    pub stream_counter: Option<u64>,
}

/// Builds [`SampleCosetPolynomialParams`].
pub fn build_sample_coset_polynomial_params(
    overrides: SampleCosetPolynomialParamsOverrides,
) -> SampleCosetPolynomialParams {
    SampleCosetPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        width: overrides.width.unwrap_or_else(|| {
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
                denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
            })
        }),
        stream_counter: overrides.stream_counter.unwrap_or(0),
    }
}

/// Optional overrides for [`build_sample_coset_polynomial_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCosetPolynomialPayloadOverrides;

/// Builds [`SampleCosetPolynomialPayload`], taking borrowed `seed`, `domain_tag`, `transcript_context`, and `coset_centers` in field order ahead of `overrides`.
pub fn build_sample_coset_polynomial_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    coset_centers: &'a [RationalCosetCenter],
    _overrides: SampleCosetPolynomialPayloadOverrides,
) -> SampleCosetPolynomialPayload<'a> {
    SampleCosetPolynomialPayload {
        seed,
        domain_tag,
        transcript_context,
        coset_centers,
    }
}

/// Optional overrides for [`build_sample_coset_polynomial_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleCosetPolynomialSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<SignedPolynomial>,
}

/// Builds [`SampleCosetPolynomialSuccessReturn`].
pub fn build_sample_coset_polynomial_success_return(
    overrides: SampleCosetPolynomialSuccessReturnOverrides,
) -> SampleCosetPolynomialSuccessReturn {
    SampleCosetPolynomialSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}
