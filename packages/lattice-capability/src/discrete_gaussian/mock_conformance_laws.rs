//! Conformance law evaluators invoked by [`super::mock_conformance::run_discrete_gaussian_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    DiscreteDistributionKind, GaussianWidth, MIN_SAMPLER_SEED_BYTE_LENGTH, RationalCosetCenter,
    RationalCosetCenterConstructorParams,
};
use super::interface_ops::{
    IDiscreteGaussianCapability, SampleCosetPolynomialParams, SampleCosetPolynomialPayload,
    SampleCosetScalarParams, SampleCosetScalarPayload, SampleCosetScalarsParams,
    SampleCosetScalarsPayload, SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
    SampleGaussianVectorParams, SampleGaussianVectorPayload,
};
use super::mock::{
    DEFAULT_SAMPLER_DOMAIN_TAG, DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
    SeededRationalCosetCentersParams, build_seeded_rational_coset_centers,
};
use super::mock_conformance::{
    DiscreteGaussianConformanceCheck, DiscreteGaussianConformanceError,
    DiscreteGaussianConformanceRegressionCase,
};

pub(super) fn build_seeded_wrapper(base_seed: [u8; 32], tweak: u64) -> SecretWrapper {
    let mut bytes = base_seed.to_vec();
    let tweak_bytes = tweak.to_le_bytes();
    for i in 0..8 {
        bytes[i] ^= tweak_bytes[i];
    }
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(bytes),
    })
}

fn expected_second_moment_u128(sample_total: usize, width: GaussianWidth) -> u128 {
    let n = u128::from(u64::try_from(sample_total).expect("sample_total fits u64"));
    let num = u128::from(width.numerator());
    let den = u128::from(width.denominator());
    let q = num.checked_div(den).unwrap_or(0);
    let r = num.checked_rem(den).unwrap_or(0);
    let term1 = n.saturating_mul(q.saturating_mul(q));
    let term2 = n
        .saturating_mul(2)
        .saturating_mul(q)
        .saturating_mul(r)
        .checked_div(den)
        .unwrap_or(0);
    let den_sq = den.saturating_mul(den);
    let term3 = n
        .saturating_mul(r.saturating_mul(r))
        .checked_div(den_sq)
        .unwrap_or(0);
    term1.saturating_add(term2).saturating_add(term3)
}

pub(super) fn ceil_isqrt_u128(value: u128) -> u128 {
    if value <= 1 {
        return value;
    }
    let mut x = 1_u128 << ((128_u32.saturating_sub(value.leading_zeros())).div_ceil(2));
    loop {
        let q = value.checked_div(x).unwrap_or(0);
        let next = (x.saturating_add(q)) >> 1;
        if next >= x {
            break;
        }
        x = next;
    }
    if x.saturating_mul(x) < value {
        x.saturating_add(1)
    } else {
        x
    }
}

fn eval_gaussian_poly<C: IDiscreteGaussianCapability>(
    capability: &C,
    check: DiscreteGaussianConformanceCheck,
    params: SampleGaussianPolynomialParams,
    payload: SampleGaussianPolynomialPayload<'_>,
    sample_index: u64,
) -> Result<SignedPolynomial, DiscreteGaussianConformanceError> {
    capability
        .sample_gaussian_polynomial(params, payload)
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree: params.degree,
            width: Some(params.width),
            sample_index,
            error,
        })
        .map(|ok| ok.polynomial)
}

pub(super) fn verify_regression_case<C: IDiscreteGaussianCapability>(
    capability: &C,
    regression: &DiscreteGaussianConformanceRegressionCase,
    sample_index: u64,
) -> Result<(), DiscreteGaussianConformanceError> {
    let check = DiscreteGaussianConformanceCheck::DeterministicReplayAndDomainSeparation;
    let degree = regression.degree;
    let base_params = SampleGaussianPolynomialParams {
        degree,
        width: regression.direct_width,
        stream_counter: sample_index,
    };
    let base_payload = SampleGaussianPolynomialPayload {
        seed: &regression.seed,
        domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
        transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
    };

    let first = eval_gaussian_poly(capability, check, base_params, base_payload, sample_index)?;
    let replay = eval_gaussian_poly(capability, check, base_params, base_payload, sample_index)?;
    let diff_tag = eval_gaussian_poly(
        capability,
        check,
        base_params,
        SampleGaussianPolynomialPayload {
            domain_tag: b"chaintorrent.discrete_gaussian.alternate_domain",
            ..base_payload
        },
        sample_index,
    )?;
    let diff_counter = eval_gaussian_poly(
        capability,
        check,
        SampleGaussianPolynomialParams {
            stream_counter: sample_index.wrapping_add(1),
            ..base_params
        },
        base_payload,
        sample_index,
    )?;

    let alt_material_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: regression.seed.form_descriptor().declared_byte_length(),
        }),
        secret_bytes: Some(regression.seed.expose_secret_bytes().to_vec()),
    });
    let diff_material = eval_gaussian_poly(
        capability,
        check,
        base_params,
        SampleGaussianPolynomialPayload {
            seed: &alt_material_seed,
            ..base_payload
        },
        sample_index,
    )?;

    let vec_two = capability
        .sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: regression.direct_width,
                polynomial_count: 2,
                stream_counter: sample_index,
            },
            SampleGaussianVectorPayload {
                seed: &regression.seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree,
            width: Some(regression.direct_width),
            sample_index,
            error,
        })?
        .polynomials;

    if first != replay
        || first == diff_tag
        || first == diff_counter
        || first == diff_material
        || vec_two.len() != 2
        || vec_two[0] == vec_two[1]
    {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree,
            width: Some(regression.direct_width),
            sample_index,
        });
    }

    verify_coset_translation_and_consistency(
        capability,
        degree,
        regression.direct_width,
        &regression.seed,
        &regression.coset_centers,
        sample_index,
    )?;
    verify_coset_translation_and_consistency(
        capability,
        degree,
        regression.wide_width,
        &regression.seed,
        &regression.coset_centers,
        sample_index,
    )
}

fn eval_coset_poly<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    seed: &SecretWrapper,
    centers: &[RationalCosetCenter],
    sample_index: u64,
) -> Result<SignedPolynomial, DiscreteGaussianConformanceError> {
    let check =
        DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue;
    capability
        .sample_coset_polynomial(
            SampleCosetPolynomialParams {
                degree,
                width,
                stream_counter: sample_index,
            },
            SampleCosetPolynomialPayload {
                seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                coset_centers: centers,
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree,
            width: Some(width),
            sample_index,
            error,
        })
        .map(|ok| ok.polynomial)
}

fn eval_coset_scalars<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    seed: &SecretWrapper,
    centers: &[RationalCosetCenter],
    sample_index: u64,
) -> Result<super::interface::CosetScalarSamples, DiscreteGaussianConformanceError> {
    let check =
        DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue;
    capability
        .sample_coset_scalars(
            SampleCosetScalarsParams {
                width,
                stream_counter: sample_index,
            },
            SampleCosetScalarsPayload {
                seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                coset_centers: centers,
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree,
            width: Some(width),
            sample_index,
            error,
        })
        .map(|ok| ok.samples)
}

fn shift_coset_centers(
    centers: &[RationalCosetCenter],
    shift_int: i64,
) -> Vec<RationalCosetCenter> {
    centers
        .iter()
        .map(|c| {
            let add_num = i128::from(shift_int)
                .checked_mul(i128::from(c.denominator()))
                .expect("shift * denominator fits i128");
            RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                numerator: c
                    .numerator()
                    .checked_add(add_num)
                    .expect("shifted numerator fits i128"),
                denominator: c.denominator(),
            })
            .expect("shifted RationalCosetCenter valid")
        })
        .collect()
}

fn check_coset_shift_and_tailcut(
    base_values: &[i64],
    shifted_values: &[i64],
    centers: &[RationalCosetCenter],
    shift_int: i64,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    sample_index: u64,
) -> Result<(), DiscreteGaussianConformanceError> {
    let check =
        DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue;
    let tailcut_plus_one = u128::from(width.tailcut_abs_bound()).saturating_add(1);
    for (idx, (&base_val, &shifted_val)) in
        base_values.iter().zip(shifted_values.iter()).enumerate()
    {
        let den = i128::from(centers[idx].denominator());
        let scaled_diff = i128::from(base_val)
            .saturating_mul(den)
            .saturating_sub(centers[idx].numerator())
            .unsigned_abs();
        let max_scaled = tailcut_plus_one.saturating_mul(u128::from(centers[idx].denominator()));
        if shifted_val != base_val.saturating_add(shift_int) || scaled_diff > max_scaled {
            return Err(DiscreteGaussianConformanceError::LawViolated {
                check,
                distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
                degree,
                width: Some(width),
                sample_index,
            });
        }
    }
    Ok(())
}

fn verify_coset_translation_and_consistency<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    seed: &SecretWrapper,
    centers: &[RationalCosetCenter],
    sample_index: u64,
) -> Result<(), DiscreteGaussianConformanceError> {
    let check =
        DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue;
    let shift_int: i64 = 17;

    let base_poly = eval_coset_poly(capability, degree, width, seed, centers, sample_index)?;
    let batch_samples = eval_coset_scalars(capability, degree, width, seed, centers, sample_index)?;
    let shifted_centers = shift_coset_centers(centers, shift_int);
    let scaled_centers: Vec<RationalCosetCenter> = centers
        .iter()
        .map(|c| {
            RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                numerator: c
                    .numerator()
                    .checked_mul(3)
                    .expect("3 * numerator fits i128"),
                denominator: c
                    .denominator()
                    .checked_mul(3)
                    .expect("3 * denominator fits u64"),
            })
            .expect("3x scaled RationalCosetCenter valid")
        })
        .collect();

    let shifted_poly = eval_coset_poly(
        capability,
        degree,
        width,
        seed,
        &shifted_centers,
        sample_index,
    )?;
    let scaled_poly = eval_coset_poly(
        capability,
        degree,
        width,
        seed,
        &scaled_centers,
        sample_index,
    )?;

    let single_scalar = capability
        .sample_coset_scalar(
            SampleCosetScalarParams {
                width,
                stream_counter: sample_index,
            },
            SampleCosetScalarPayload {
                seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                coset_center: &centers[0],
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree,
            width: Some(width),
            sample_index,
            error,
        })?
        .sample;
    let single_batch = eval_coset_scalars(
        capability,
        degree,
        width,
        seed,
        std::slice::from_ref(&centers[0]),
        sample_index,
    )?;

    if base_poly.coefficients() != batch_samples.samples()
        || base_poly != scaled_poly
        || single_batch.samples() != [single_scalar.value()]
    {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree,
            width: Some(width),
            sample_index,
        });
    }

    check_coset_shift_and_tailcut(
        base_poly.coefficients(),
        shifted_poly.coefficients(),
        centers,
        shift_int,
        degree,
        width,
        sample_index,
    )
}

pub(super) fn verify_gaussian_width_moments_and_coset_laws<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    base_seed: [u8; 32],
    sample_rounds: u32,
) -> Result<(), DiscreteGaussianConformanceError> {
    let check = if width.uses_direct_cdf() {
        DiscreteGaussianConformanceCheck::DirectCdfGaussianMomentsAndTailBounds
    } else {
        DiscreteGaussianConformanceCheck::WideRejectionGaussianMomentsAndTailBounds
    };
    let min_rounds = match degree {
        CyclotomicDegree::Primary256 => 2_u32,
        CyclotomicDegree::Subring128 => 4_u32,
    };
    let rounds = sample_rounds.max(min_rounds);
    let tailcut = width.tailcut_abs_bound();
    let mut total_count: usize = 0;
    let mut sum_i128: i128 = 0;
    let mut sum_sq_u128: u128 = 0;

    for round in 0..rounds {
        let sample_index = u64::from(round);
        let seed = build_seeded_wrapper(
            base_seed,
            sample_index ^ width.numerator() ^ width.denominator(),
        );
        let poly = eval_gaussian_poly(
            capability,
            check,
            SampleGaussianPolynomialParams {
                degree,
                width,
                stream_counter: sample_index,
            },
            SampleGaussianPolynomialPayload {
                seed: &seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
            sample_index,
        )?;

        for &coeff in poly.coefficients() {
            let abs_c = coeff.unsigned_abs();
            if abs_c > tailcut {
                return Err(DiscreteGaussianConformanceError::LawViolated {
                    check,
                    distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
                    degree,
                    width: Some(width),
                    sample_index,
                });
            }
            sum_i128 = sum_i128.saturating_add(i128::from(coeff));
            let abs_u128 = u128::from(abs_c);
            sum_sq_u128 = sum_sq_u128.saturating_add(abs_u128.saturating_mul(abs_u128));
            total_count = total_count.saturating_add(1);
        }
    }

    let n_u128 = u128::from(u64::try_from(total_count).expect("total_count fits u64"));
    let sqrt_n = ceil_isqrt_u128(n_u128);
    let lhs_mean = sum_i128
        .unsigned_abs()
        .saturating_mul(u128::from(width.denominator()));
    let rhs_mean = 8_u128
        .saturating_mul(sqrt_n)
        .saturating_mul(u128::from(width.numerator()));
    if lhs_mean > rhs_mean {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree,
            width: Some(width),
            sample_index: 0,
        });
    }

    if width.numerator().saturating_mul(2) >= width.denominator() {
        let expected_s2 = expected_second_moment_u128(total_count, width);
        let low_s2 = expected_s2 / 2;
        let high_s2 = expected_s2.saturating_add((expected_s2.saturating_mul(3)) / 5);
        if sum_sq_u128 < low_s2 || sum_sq_u128 > high_s2 {
            return Err(DiscreteGaussianConformanceError::LawViolated {
                check,
                distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
                degree,
                width: Some(width),
                sample_index: 0,
            });
        }
    } else if sum_sq_u128 > n_u128 {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree,
            width: Some(width),
            sample_index: 0,
        });
    }

    let coset_seed = build_seeded_wrapper(base_seed, 0xC05E_7000 ^ width.numerator());
    let centers = build_seeded_rational_coset_centers(SeededRationalCosetCentersParams {
        count: 16,
        denominator: 2,
        max_abs_numerator: 1_000,
        seed: base_seed,
        sample_index: width.numerator() ^ u64::try_from(degree.degree()).expect("degree fits u64"),
    });
    verify_coset_batch_translation(capability, degree, width, &coset_seed, &centers)
}

fn verify_coset_batch_translation<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    width: GaussianWidth,
    seed: &SecretWrapper,
    centers: &[RationalCosetCenter],
) -> Result<(), DiscreteGaussianConformanceError> {
    let shift_int: i64 = -23;
    let shifted_centers = shift_coset_centers(centers, shift_int);
    let base_batch = eval_coset_scalars(capability, degree, width, seed, centers, 0)?;
    let shifted_batch = eval_coset_scalars(capability, degree, width, seed, &shifted_centers, 0)?;
    check_coset_shift_and_tailcut(
        base_batch.samples(),
        shifted_batch.samples(),
        centers,
        shift_int,
        degree,
        width,
        0,
    )
}
