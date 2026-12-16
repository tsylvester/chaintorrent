//! `CBD_2`, uniform / fixed-weight ternary, and secret-free input-bounds refusal conformance laws invoked by
//! [`super::mock_conformance::run_discrete_gaussian_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::ntt_ring::{CyclotomicDegree, MAX_MODULE_DIMENSION};

use super::interface::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, CBD2_ABS_BOUND,
    DiscreteDistributionKind, DiscreteGaussianError, GaussianWidth, MAX_BATCH_SCALAR_COUNT,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH, RationalCosetCenter, RationalCosetCenterConstructorParams,
    TERNARY_ABS_BOUND,
};
use super::interface_ops::{
    IDiscreteGaussianCapability, SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload,
    SampleCbd2VectorParams, SampleCbd2VectorPayload, SampleCosetScalarParams,
    SampleCosetScalarPayload, SampleCosetScalarsParams, SampleCosetScalarsPayload,
    SampleFixedWeightTernaryPolynomialParams, SampleFixedWeightTernaryPolynomialPayload,
    SampleFixedWeightTernaryVectorParams, SampleFixedWeightTernaryVectorPayload,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload, SampleGaussianVectorParams,
    SampleGaussianVectorPayload, SampleUniformTernaryPolynomialParams,
    SampleUniformTernaryPolynomialPayload, SampleUniformTernaryVectorParams,
    SampleUniformTernaryVectorPayload,
};
use super::mock::{DEFAULT_SAMPLER_DOMAIN_TAG, DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT};
use super::mock_conformance::{DiscreteGaussianConformanceCheck, DiscreteGaussianConformanceError};
use super::mock_conformance_laws::{build_seeded_wrapper, ceil_isqrt_u128};

pub(super) fn verify_cbd2_and_ternary_laws<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    base_seed: [u8; 32],
    sample_rounds: u32,
) -> Result<(), DiscreteGaussianConformanceError> {
    let cbd_check = DiscreteGaussianConformanceCheck::CenteredBinomialEta2DistributionAndBounds;
    let rounds = sample_rounds.max(4);
    let mut cbd_seen = [false; 5];
    let mut cbd_total: usize = 0;
    let mut cbd_sum: i128 = 0;
    let mut cbd_sq: u128 = 0;

    for round in 0..rounds {
        let sample_index = u64::from(round);
        let seed = build_seeded_wrapper(base_seed, 0xCBD2_0000 ^ sample_index);
        let poly = capability
            .sample_cbd2_polynomial(
                SampleCbd2PolynomialParams {
                    degree,
                    stream_counter: sample_index,
                },
                SampleCbd2PolynomialPayload {
                    seed: &seed,
                    domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                    transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                },
            )
            .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
                check: cbd_check,
                distribution_kind: DiscreteDistributionKind::CenteredBinomialEta2,
                degree,
                width: None,
                sample_index,
                error,
            })?
            .polynomial;

        for &coeff in poly.coefficients() {
            if coeff.unsigned_abs() > CBD2_ABS_BOUND {
                return Err(DiscreteGaussianConformanceError::LawViolated {
                    check: cbd_check,
                    distribution_kind: DiscreteDistributionKind::CenteredBinomialEta2,
                    degree,
                    width: None,
                    sample_index,
                });
            }
            let slot = usize::try_from(coeff.saturating_add(2)).expect("[-2, 2] + 2 in 0..=4");
            cbd_seen[slot] = true;
            cbd_sum = cbd_sum.saturating_add(i128::from(coeff));
            let abs_u = u128::from(coeff.unsigned_abs());
            cbd_sq = cbd_sq.saturating_add(abs_u.saturating_mul(abs_u));
            cbd_total = cbd_total.saturating_add(1);
        }
    }

    let cbd_vec_seed = build_seeded_wrapper(base_seed, 0xCBD2_9999);
    let cbd_vec = capability
        .sample_cbd2_vector(
            SampleCbd2VectorParams {
                degree,
                polynomial_count: 2,
                stream_counter: 0,
            },
            SampleCbd2VectorPayload {
                seed: &cbd_vec_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check: cbd_check,
            distribution_kind: DiscreteDistributionKind::CenteredBinomialEta2,
            degree,
            width: None,
            sample_index: 0,
            error,
        })?
        .polynomials;

    let cbd_n = u128::from(u64::try_from(cbd_total).expect("cbd_total fits u64"));
    let cbd_sqrt_n = ceil_isqrt_u128(cbd_n);
    if !cbd_seen.iter().all(|&b| b)
        || cbd_sum.unsigned_abs() > 8_u128.saturating_mul(cbd_sqrt_n)
        || cbd_sq < (cbd_n / 2)
        || cbd_sq > (cbd_n.saturating_mul(3) / 2)
        || cbd_vec.len() != 2
        || cbd_vec[0] == cbd_vec[1]
    {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check: cbd_check,
            distribution_kind: DiscreteDistributionKind::CenteredBinomialEta2,
            degree,
            width: None,
            sample_index: 0,
        });
    }

    verify_ternary_distribution_laws(capability, degree, base_seed, rounds)
}

fn verify_ternary_distribution_laws<C: IDiscreteGaussianCapability>(
    capability: &C,
    degree: CyclotomicDegree,
    base_seed: [u8; 32],
    rounds: u32,
) -> Result<(), DiscreteGaussianConformanceError> {
    let tern_check = DiscreteGaussianConformanceCheck::UniformAndFixedWeightTernaryLaws;
    let mut counts = [0_usize; 3];
    let mut tern_total: usize = 0;

    for round in 0..rounds {
        let sample_index = u64::from(round);
        let seed = build_seeded_wrapper(base_seed, 0x7E24_0000 ^ sample_index);
        let poly = capability
            .sample_uniform_ternary_polynomial(
                SampleUniformTernaryPolynomialParams {
                    degree,
                    stream_counter: sample_index,
                },
                SampleUniformTernaryPolynomialPayload {
                    seed: &seed,
                    domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                    transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                },
            )
            .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
                check: tern_check,
                distribution_kind: DiscreteDistributionKind::UniformTernary,
                degree,
                width: None,
                sample_index,
                error,
            })?
            .polynomial;

        for &coeff in poly.coefficients() {
            if coeff.unsigned_abs() > TERNARY_ABS_BOUND {
                return Err(DiscreteGaussianConformanceError::LawViolated {
                    check: tern_check,
                    distribution_kind: DiscreteDistributionKind::UniformTernary,
                    degree,
                    width: None,
                    sample_index,
                });
            }
            let slot = usize::try_from(coeff.saturating_add(1)).expect("[-1, 1] + 1 in 0..=2");
            counts[slot] = counts[slot].saturating_add(1);
            tern_total = tern_total.saturating_add(1);
        }
    }

    let min_bucket = tern_total / 5;
    let max_bucket = tern_total / 2;
    if counts.iter().any(|&c| c < min_bucket || c > max_bucket) {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check: tern_check,
            distribution_kind: DiscreteDistributionKind::UniformTernary,
            degree,
            width: None,
            sample_index: 0,
        });
    }

    let ut_seed = build_seeded_wrapper(base_seed, 0x7E24_8888);
    let ut_vec = capability
        .sample_uniform_ternary_vector(
            SampleUniformTernaryVectorParams {
                degree,
                polynomial_count: 2,
                stream_counter: 0,
            },
            SampleUniformTernaryVectorPayload {
                seed: &ut_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
            check: tern_check,
            distribution_kind: DiscreteDistributionKind::UniformTernary,
            degree,
            width: None,
            sample_index: 0,
            error,
        })?
        .polynomials;
    if ut_vec.len() != 2 || ut_vec[0] == ut_vec[1] {
        return Err(DiscreteGaussianConformanceError::LawViolated {
            check: tern_check,
            distribution_kind: DiscreteDistributionKind::UniformTernary,
            degree,
            width: None,
            sample_index: 0,
        });
    }

    for weight in [
        0_usize,
        BEZOUT_D_TILDE_TERNARY_WEIGHT,
        BEZOUT_FG_TERNARY_WEIGHT,
        degree.degree(),
    ] {
        let fw_seed = build_seeded_wrapper(
            base_seed,
            0xF1ED_0000 ^ u64::try_from(weight).expect("weight fits u64"),
        );
        let fw_vec = capability
            .sample_fixed_weight_ternary_vector(
                SampleFixedWeightTernaryVectorParams {
                    degree,
                    ternary_weight: weight,
                    polynomial_count: 2,
                    stream_counter: 0,
                },
                SampleFixedWeightTernaryVectorPayload {
                    seed: &fw_seed,
                    domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                    transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                },
            )
            .map_err(|error| DiscreteGaussianConformanceError::OperationFailed {
                check: tern_check,
                distribution_kind: DiscreteDistributionKind::FixedWeightTernary,
                degree,
                width: None,
                sample_index: 0,
                error,
            })?
            .polynomials;

        if fw_vec.len() != 2 || (weight > 0 && fw_vec[0] == fw_vec[1]) {
            return Err(DiscreteGaussianConformanceError::LawViolated {
                check: tern_check,
                distribution_kind: DiscreteDistributionKind::FixedWeightTernary,
                degree,
                width: None,
                sample_index: 0,
            });
        }
        for poly in &fw_vec {
            let l1 = poly.coefficients().iter().filter(|&&c| c != 0).count();
            let in_range = poly
                .coefficients()
                .iter()
                .all(|c| c.unsigned_abs() <= TERNARY_ABS_BOUND);
            if !in_range || l1 != weight {
                return Err(DiscreteGaussianConformanceError::LawViolated {
                    check: tern_check,
                    distribution_kind: DiscreteDistributionKind::FixedWeightTernary,
                    degree,
                    width: None,
                    sample_index: 0,
                });
            }
        }
    }
    Ok(())
}

fn check_refusal<T>(
    result: Result<T, DiscreteGaussianError>,
    expected: DiscreteGaussianError,
    distribution_kind: DiscreteDistributionKind,
    degree: CyclotomicDegree,
    width: Option<GaussianWidth>,
    sample_index: u64,
) -> Result<(), DiscreteGaussianConformanceError> {
    match result {
        Err(actual) if actual == expected => Ok(()),
        other => Err(DiscreteGaussianConformanceError::RefusalContractBroken {
            check: DiscreteGaussianConformanceCheck::InputBoundsAndZeroizingSecretSafety,
            distribution_kind,
            degree,
            width,
            sample_index,
            actual_error: other.err(),
        }),
    }
}

pub(super) fn verify_input_bounds_and_secret_safety<C: IDiscreteGaussianCapability>(
    capability: &C,
    base_seed: [u8; 32],
) -> Result<(), DiscreteGaussianConformanceError> {
    let check = DiscreteGaussianConformanceCheck::InputBoundsAndZeroizingSecretSafety;
    let degree = CyclotomicDegree::Subring128;
    let width = super::mock::build_gaussian_width(Default::default());
    let valid_seed = build_seeded_wrapper(base_seed, 0x5AFE_0001);

    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(b"SECRET_SEED_16!!".to_vec()),
    });
    let expected_short = DiscreteGaussianError::SeedByteLengthOutOfBounds {
        min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
        actual_byte_length: 16,
    };
    if expected_short.to_string().contains("SECRET_SEED") {
        return Err(DiscreteGaussianConformanceError::RefusalContractBroken {
            check,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree,
            width: Some(width),
            sample_index: 0,
            actual_error: Some(expected_short),
        });
    }
    check_refusal(
        capability.sample_gaussian_polynomial(
            SampleGaussianPolynomialParams {
                degree,
                width,
                stream_counter: 0,
            },
            SampleGaussianPolynomialPayload {
                seed: &short_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        ),
        expected_short,
        DiscreteDistributionKind::ZeroCenteredGaussian,
        degree,
        Some(width),
        0,
    )?;

    check_refusal(
        capability.sample_cbd2_polynomial(
            SampleCbd2PolynomialParams {
                degree,
                stream_counter: 0,
            },
            SampleCbd2PolynomialPayload {
                seed: &valid_seed,
                domain_tag: b"",
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        ),
        DiscreteGaussianError::EmptyDomainTag,
        DiscreteDistributionKind::CenteredBinomialEta2,
        degree,
        None,
        1,
    )?;

    let big_tag = vec![b't'; MAX_DOMAIN_TAG_BYTE_LENGTH.saturating_add(1)];
    check_refusal(
        capability.sample_uniform_ternary_polynomial(
            SampleUniformTernaryPolynomialParams {
                degree,
                stream_counter: 0,
            },
            SampleUniformTernaryPolynomialPayload {
                seed: &valid_seed,
                domain_tag: &big_tag,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        ),
        DiscreteGaussianError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH.saturating_add(1),
        },
        DiscreteDistributionKind::UniformTernary,
        degree,
        None,
        2,
    )?;

    let big_ctx = vec![b'c'; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH.saturating_add(1)];
    check_refusal(
        capability.sample_gaussian_polynomial(
            SampleGaussianPolynomialParams {
                degree,
                width,
                stream_counter: 0,
            },
            SampleGaussianPolynomialPayload {
                seed: &valid_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: &big_ctx,
            },
        ),
        DiscreteGaussianError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH.saturating_add(1),
        },
        DiscreteDistributionKind::ZeroCenteredGaussian,
        degree,
        Some(width),
        3,
    )?;

    check_refusal(
        capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width,
                polynomial_count: 0,
                stream_counter: 0,
            },
            SampleGaussianVectorPayload {
                seed: &valid_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        ),
        DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        },
        DiscreteDistributionKind::ZeroCenteredGaussian,
        degree,
        Some(width),
        4,
    )?;

    let over_weight = degree.degree().saturating_add(1);
    check_refusal(
        capability.sample_fixed_weight_ternary_polynomial(
            SampleFixedWeightTernaryPolynomialParams {
                degree,
                ternary_weight: over_weight,
                stream_counter: 0,
            },
            SampleFixedWeightTernaryPolynomialPayload {
                seed: &valid_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            },
        ),
        DiscreteGaussianError::TernaryWeightExceedsDegree {
            degree,
            max_weight: degree.degree(),
            actual_weight: over_weight,
        },
        DiscreteDistributionKind::FixedWeightTernary,
        degree,
        None,
        5,
    )?;

    check_refusal(
        capability.sample_coset_scalars(
            SampleCosetScalarsParams {
                width,
                stream_counter: 0,
            },
            SampleCosetScalarsPayload {
                seed: &valid_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                coset_centers: &[],
            },
        ),
        DiscreteGaussianError::ScalarBatchCountOutOfBounds {
            min_count: 1,
            max_count: MAX_BATCH_SCALAR_COUNT,
            actual_count: 0,
        },
        DiscreteDistributionKind::IntegerCosetGaussian,
        degree,
        Some(width),
        6,
    )?;

    let huge_center = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
        numerator: i128::from(i64::MAX).saturating_add(10_000_987),
        denominator: 1,
    })
    .expect("huge i128 center valid");
    let expected_overflow = DiscreteGaussianError::CosetSampleOverflow { index: 0 };
    let center_dbg = format!("{huge_center:?} {huge_center}");
    if expected_overflow.to_string().contains("10000987") || center_dbg.contains("10000987") {
        return Err(DiscreteGaussianConformanceError::RefusalContractBroken {
            check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree,
            width: Some(width),
            sample_index: 7,
            actual_error: Some(expected_overflow),
        });
    }
    check_refusal(
        capability.sample_coset_scalar(
            SampleCosetScalarParams {
                width,
                stream_counter: 0,
            },
            SampleCosetScalarPayload {
                seed: &valid_seed,
                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                coset_center: &huge_center,
            },
        ),
        expected_overflow,
        DiscreteDistributionKind::IntegerCosetGaussian,
        degree,
        Some(width),
        7,
    )
}
