//! Reusable four-slot [`super::IDiscreteGaussianCapability`] conformance runner verifying all `7` deterministic
//! replay, direct-CDF, wide-rejection, 1D integer coset, `CBD_2`, ternary, and secret-free refusal laws across
//! persisted regression cases, boundary extremes, and `SHAKE256`-seeded samples.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::ntt_ring::CyclotomicDegree;

use super::interface::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_CAPSULE_X0_STD_DENOMINATOR,
    C12_CAPSULE_X0_STD_NUMERATOR, C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR,
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, DIRECT_CDF_MAX_STD_DEV, DiscreteDistributionKind,
    DiscreteGaussianError, GaussianWidth, MAX_GAUSSIAN_STD_DEV,
    MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
    MIN_SAMPLER_SEED_BYTE_LENGTH, RationalCosetCenter,
};
use super::interface_ops::IDiscreteGaussianCapability;
use super::mock::{
    DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, GaussianWidthConstructorParamsOverrides,
    SeededRationalCosetCentersParams, build_gaussian_width, build_seeded_rational_coset_centers,
};

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_discrete_gaussian_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteGaussianConformanceRegressionCase {
    /// Cyclotomic degree (`Primary256` or `Subring128`) for polynomial laws.
    pub degree: CyclotomicDegree,
    /// Validated direct-CDF rational width (`σ <= 8`).
    pub direct_width: GaussianWidth,
    /// Validated wide-rejection rational width (`8 < σ <= 2^{45}`).
    pub wide_width: GaussianWidth,
    /// Fixed-weight ternary Hamming weight (`<= degree.degree()`).
    pub ternary_weight: usize,
    /// Zeroize-on-drop `SecretWrapper` sampler seed (`32..=1024` bytes).
    pub seed: SecretWrapper,
    /// Slice of `degree.degree()` rational coset centers for 1D coset laws.
    pub coset_centers: Vec<RationalCosetCenter>,
}

/// Collaborator dependency slot for [`run_discrete_gaussian_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscreteGaussianConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_discrete_gaussian_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded multi-polynomial samples verified per parameter width.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of parameter widths and persisted regression cases for [`run_discrete_gaussian_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteGaussianConformancePayload {
    /// Parameter-table direct-CDF and wide-rejection `GaussianWidth` instances across `[1/16, 2^{45}]`.
    pub widths: Vec<GaussianWidth>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<DiscreteGaussianConformanceRegressionCase>,
}

/// Success return value of [`run_discrete_gaussian_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded law checks verified.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `7` deterministic, statistical, coset, ternary, and secret-safety laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscreteGaussianConformanceCheck {
    /// Deterministic bit-for-bit replay and sponge domain separation across seeds, tags, contexts, counters, and kinds.
    DeterministicReplayAndDomainSeparation,
    /// Direct-CDF (`σ <= 8`) `20 σ` tailcut bounds and empirical mean/variance moments across `Primary256` and `Subring128`.
    DirectCdfGaussianMomentsAndTailBounds,
    /// Wide-rejection (`8 < σ <= 2^{45}`) `20 σ` tailcut bounds and empirical moments across `Primary256` and `Subring128`.
    WideRejectionGaussianMomentsAndTailBounds,
    /// 1D integer coset translation invariance (`sample(c + m) == sample(c) + m`), rational-scale invariance, and reissue bounds.
    IntegerCosetTranslationInvarianceAndMemorylessReissue,
    /// Centered binomial `CBD_2` `[-2, 2]` support bounds, full-support coverage, and `σ^2 = 1` empirical variance.
    CenteredBinomialEta2DistributionAndBounds,
    /// Uniform `{-1, 0, 1}` balance and fixed-weight ternary exact `‖f‖_1 = w` laws (`E94` weights `0`, `8`, `32`, `d`).
    UniformAndFixedWeightTernaryLaws,
    /// Input-bounds refusal contracts and secret-free `Debug`/`Display` diagnostic redaction.
    InputBoundsAndZeroizingSecretSafety,
}

impl DiscreteGaussianConformanceCheck {
    /// Complete ordered array of all `7` closed [`DiscreteGaussianConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::DeterministicReplayAndDomainSeparation,
        Self::DirectCdfGaussianMomentsAndTailBounds,
        Self::WideRejectionGaussianMomentsAndTailBounds,
        Self::IntegerCosetTranslationInvarianceAndMemorylessReissue,
        Self::CenteredBinomialEta2DistributionAndBounds,
        Self::UniformAndFixedWeightTernaryLaws,
        Self::InputBoundsAndZeroizingSecretSafety,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicReplayAndDomainSeparation => {
                "deterministic_replay_and_domain_separation"
            }
            Self::DirectCdfGaussianMomentsAndTailBounds => {
                "direct_cdf_gaussian_moments_and_tail_bounds"
            }
            Self::WideRejectionGaussianMomentsAndTailBounds => {
                "wide_rejection_gaussian_moments_and_tail_bounds"
            }
            Self::IntegerCosetTranslationInvarianceAndMemorylessReissue => {
                "integer_coset_translation_invariance_and_memoryless_reissue"
            }
            Self::CenteredBinomialEta2DistributionAndBounds => {
                "centered_binomial_eta2_distribution_and_bounds"
            }
            Self::UniformAndFixedWeightTernaryLaws => "uniform_and_fixed_weight_ternary_laws",
            Self::InputBoundsAndZeroizingSecretSafety => "input_bounds_and_zeroizing_secret_safety",
        }
    }
}

/// Typed conformance violation returned by [`run_discrete_gaussian_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscreteGaussianConformanceError {
    /// Capability returned an unexpected `Err(DiscreteGaussianError)` on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: DiscreteGaussianConformanceCheck,
        /// Closed distribution kind under test.
        distribution_kind: DiscreteDistributionKind,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Rational Gaussian width of the failing case, if applicable.
        width: Option<GaussianWidth>,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying `DiscreteGaussianError` surfaced by the capability.
        error: DiscreteGaussianError,
    },
    /// Capability output violated the determinism, tailcut, moment, coset, or Hamming-weight law under test.
    LawViolated {
        /// Violated conformance check identifier.
        check: DiscreteGaussianConformanceCheck,
        /// Closed distribution kind under test.
        distribution_kind: DiscreteDistributionKind,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Rational Gaussian width of the failing case, if applicable.
        width: Option<GaussianWidth>,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse an out-of-bounds input or leaked secret data in diagnostic text.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: DiscreteGaussianConformanceCheck,
        /// Closed distribution kind under test.
        distribution_kind: DiscreteDistributionKind,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Rational Gaussian width of the failing case, if applicable.
        width: Option<GaussianWidth>,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<DiscreteGaussianError>,
    },
}

impl Display for DiscreteGaussianConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                distribution_kind,
                degree,
                width,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, {}, width {:?}, sample {}): {}",
                check.name(),
                distribution_kind.name(),
                degree.name(),
                width,
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                distribution_kind,
                degree,
                width,
                sample_index,
            } => write!(
                f,
                "conformance check {} law violated on ({}, {}, width {:?}, sample {})",
                check.name(),
                distribution_kind.name(),
                degree.name(),
                width,
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                distribution_kind,
                degree,
                width,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal broken on ({}, {}, width {:?}, sample {}): {:?}",
                check.name(),
                distribution_kind.name(),
                degree.name(),
                width,
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for DiscreteGaussianConformanceError {}

/// Two-arm return type for [`run_discrete_gaussian_conformance`].
pub type DiscreteGaussianConformanceReturn =
    Result<DiscreteGaussianConformanceSuccessReturn, DiscreteGaussianConformanceError>;

/// Optional overrides for [`build_discrete_gaussian_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscreteGaussianConformanceRegressionCaseOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `direct_width` (`3 / 2 = 1.5` by default).
    pub direct_width: Option<GaussianWidth>,
    /// Optional replacement `wide_width` (`9 / 1 = 9.0` by default).
    pub wide_width: Option<GaussianWidth>,
    /// Optional replacement `ternary_weight` (`BEZOUT_D_TILDE_TERNARY_WEIGHT = 8` by default).
    pub ternary_weight: Option<usize>,
    /// Optional replacement `seed`.
    pub seed: Option<SecretWrapper>,
    /// Optional replacement `coset_centers`.
    pub coset_centers: Option<Vec<RationalCosetCenter>>,
}

/// Builds [`DiscreteGaussianConformanceRegressionCase`].
pub fn build_discrete_gaussian_conformance_regression_case(
    overrides: DiscreteGaussianConformanceRegressionCaseOverrides,
) -> DiscreteGaussianConformanceRegressionCase {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    let direct_width = overrides.direct_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
            denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
        })
    });
    let wide_width = overrides.wide_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(C12_SALE_STD_NUMERATOR),
            denominator: Some(C12_SALE_STD_DENOMINATOR),
        })
    });
    let ternary_weight = overrides
        .ternary_weight
        .unwrap_or(BEZOUT_D_TILDE_TERNARY_WEIGHT)
        .min(degree.degree());
    let seed = overrides.seed.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            }),
            secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
        })
    });
    let coset_centers = overrides.coset_centers.unwrap_or_else(|| {
        build_seeded_rational_coset_centers(SeededRationalCosetCentersParams {
            count: degree.degree(),
            denominator: C12_REISSUE_HALF_STD_DENOMINATOR,
            max_abs_numerator: 50_000,
            seed: DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED,
            sample_index: 0,
        })
    });
    DiscreteGaussianConformanceRegressionCase {
        degree,
        direct_width,
        wide_width,
        ternary_weight,
        seed,
        coset_centers,
    }
}

/// Optional overrides for [`build_discrete_gaussian_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianConformanceDepsOverrides;

/// Builds [`DiscreteGaussianConformanceDeps`], taking borrowed generic `capability` handle ahead of `overrides`.
pub fn build_discrete_gaussian_conformance_deps<'a, C: IDiscreteGaussianCapability>(
    capability: &'a C,
    _overrides: DiscreteGaussianConformanceDepsOverrides,
) -> DiscreteGaussianConformanceDeps<'a, C> {
    DiscreteGaussianConformanceDeps { capability }
}

/// Optional overrides for [`build_discrete_gaussian_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`2` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`DiscreteGaussianConformanceParams`].
pub fn build_discrete_gaussian_conformance_params(
    overrides: DiscreteGaussianConformanceParamsOverrides,
) -> DiscreteGaussianConformanceParams {
    DiscreteGaussianConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(2),
        seed: overrides
            .seed
            .unwrap_or(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED),
    }
}

fn default_parameter_table_widths() -> Vec<GaussianWidth> {
    [
        (
            MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
            MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
        ),
        (C12_TRAPDOOR_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR),
        (C12_CAPSULE_X0_STD_NUMERATOR, C12_CAPSULE_X0_STD_DENOMINATOR),
        (
            C12_REISSUE_HALF_STD_NUMERATOR,
            C12_REISSUE_HALF_STD_DENOMINATOR,
        ),
        (DIRECT_CDF_MAX_STD_DEV, 1),
        (C12_SALE_STD_NUMERATOR, C12_SALE_STD_DENOMINATOR),
        (296_147, 1),
        (1_u64 << 30, 1),
        (MAX_GAUSSIAN_STD_DEV, 1),
    ]
    .into_iter()
    .map(|(num, den)| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(num),
            denominator: Some(den),
        })
    })
    .collect()
}

fn default_regression_cases() -> Vec<DiscreteGaussianConformanceRegressionCase> {
    let reissue_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
        denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
    });
    let mp12_wide = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(296_147),
        denominator: Some(1),
    });
    vec![
        build_discrete_gaussian_conformance_regression_case(
            DiscreteGaussianConformanceRegressionCaseOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                ternary_weight: Some(BEZOUT_FG_TERNARY_WEIGHT),
                ..Default::default()
            },
        ),
        build_discrete_gaussian_conformance_regression_case(
            DiscreteGaussianConformanceRegressionCaseOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                direct_width: Some(reissue_width),
                wide_width: Some(mp12_wide),
                ternary_weight: Some(BEZOUT_D_TILDE_TERNARY_WEIGHT),
                ..Default::default()
            },
        ),
    ]
}

/// Optional overrides for [`build_discrete_gaussian_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscreteGaussianConformancePayloadOverrides {
    /// Optional replacement `widths`.
    pub widths: Option<Vec<GaussianWidth>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<DiscreteGaussianConformanceRegressionCase>>,
}

/// Builds [`DiscreteGaussianConformancePayload`] across `[MP12]`, `C12-MP`, `E77`, and `E94` widths and degrees.
pub fn build_discrete_gaussian_conformance_payload(
    overrides: DiscreteGaussianConformancePayloadOverrides,
) -> DiscreteGaussianConformancePayload {
    DiscreteGaussianConformancePayload {
        widths: overrides
            .widths
            .unwrap_or_else(default_parameter_table_widths),
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_regression_cases),
    }
}

/// Optional overrides for [`build_discrete_gaussian_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`DiscreteGaussianConformanceSuccessReturn`].
pub fn build_discrete_gaussian_conformance_success_return(
    overrides: DiscreteGaussianConformanceSuccessReturnOverrides,
) -> DiscreteGaussianConformanceSuccessReturn {
    DiscreteGaussianConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(7),
    }
}

/// Reusable four-slot conformance runner verifying all `7` [`DiscreteGaussianConformanceCheck`] laws across
/// persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples over
/// [`CyclotomicDegree::Primary256`] and [`CyclotomicDegree::Subring128`].
pub fn run_discrete_gaussian_conformance<C: IDiscreteGaussianCapability>(
    deps: &DiscreteGaussianConformanceDeps<'_, C>,
    params: DiscreteGaussianConformanceParams,
    payload: DiscreteGaussianConformancePayload,
) -> DiscreteGaussianConformanceReturn {
    let mut cases_verified: usize = 0;

    for (idx, regression) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).expect("regression index fits u64");
        super::mock_conformance_laws::verify_regression_case(
            deps.capability,
            regression,
            sample_index,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let sample_rounds = params.sample_count.max(1);
    for degree in CyclotomicDegree::ALL {
        for width in &payload.widths {
            super::mock_conformance_laws::verify_gaussian_width_moments_and_coset_laws(
                deps.capability,
                degree,
                *width,
                params.seed,
                sample_rounds,
            )?;
            cases_verified = cases_verified.saturating_add(1);
        }
        super::mock_conformance_short_laws::verify_cbd2_and_ternary_laws(
            deps.capability,
            degree,
            params.seed,
            sample_rounds,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    super::mock_conformance_short_laws::verify_input_bounds_and_secret_safety(
        deps.capability,
        params.seed,
    )?;
    cases_verified = cases_verified.saturating_add(1);

    Ok(DiscreteGaussianConformanceSuccessReturn { cases_verified })
}
