//! Reusable `test-support` builders, `Overrides` structs, and deterministic `SHAKE256`-seeded coset-center
//! generators for [`super`] owned value types.

#![allow(clippy::expect_used)]

use tiny_keccak::{Hasher, Shake, Xof};

use crate::ntt_ring::RING_DEGREE_PRIMARY;

use super::interface::{
    C12_REISSUE_HALF_STD_DENOMINATOR, C12_TRAPDOOR_STD_DENOMINATOR, C12_TRAPDOOR_STD_NUMERATOR,
    CosetScalarSample, CosetScalarSampleConstructorParams, CosetScalarSamples,
    CosetScalarSamplesConstructorParams, GaussianWidth, GaussianWidthConstructorParams,
    MAX_BATCH_SCALAR_COUNT, MAX_COSET_CENTER_DENOMINATOR, RationalCosetCenter,
    RationalCosetCenterConstructorParams,
};
use super::interface_ops::{DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams};

/// Default `32`-byte deterministic seed for `SHAKE256`-seeded `discrete_gaussian` test-support generators.
pub const DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x47, 0x61, 0x75, 0x73,
    0x73, 0x69, 0x61, 0x6E, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
];

/// Default caller `domain_tag` slice used across `discrete_gaussian` test-support fixtures.
pub const DEFAULT_SAMPLER_DOMAIN_TAG: &[u8] =
    b"chaintorrent.lattice_capability.discrete_gaussian.v1";

/// Default public `transcript_context` slice used across `discrete_gaussian` test-support fixtures.
pub const DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT: &[u8] =
    b"default-discrete-gaussian-transcript-context";

/// Optional field overrides for [`build_gaussian_width_constructor_params`] and [`build_gaussian_width`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GaussianWidthConstructorParamsOverrides {
    /// Optional replacement standard-deviation numerator (`3` by default, `σ = 1.5`).
    pub numerator: Option<u64>,
    /// Optional replacement standard-deviation denominator (`2` by default, `σ = 1.5`).
    pub denominator: Option<u64>,
}

/// Builds valid [`GaussianWidthConstructorParams`] (`3 / 2 = 1.5` by default).
pub fn build_gaussian_width_constructor_params(
    overrides: GaussianWidthConstructorParamsOverrides,
) -> GaussianWidthConstructorParams {
    GaussianWidthConstructorParams {
        numerator: overrides.numerator.unwrap_or(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: overrides
            .denominator
            .unwrap_or(C12_TRAPDOOR_STD_DENOMINATOR),
    }
}

/// Builds a real validated [`GaussianWidth`] via [`GaussianWidth::try_new`].
pub fn build_gaussian_width(overrides: GaussianWidthConstructorParamsOverrides) -> GaussianWidth {
    GaussianWidth::try_new(build_gaussian_width_constructor_params(overrides))
        .expect("built GaussianWidthConstructorParams satisfy rational width bounds")
}

/// Optional field overrides for [`build_rational_coset_center_constructor_params`] and [`build_rational_coset_center`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RationalCosetCenterConstructorParamsOverrides {
    /// Optional replacement secret numerator (`-5` by default, `c = -5 / 2`).
    pub numerator: Option<i128>,
    /// Optional replacement non-secret denominator (`2` by default).
    pub denominator: Option<u64>,
}

/// Builds valid [`RationalCosetCenterConstructorParams`] (`-5 / 2` by default).
pub fn build_rational_coset_center_constructor_params(
    overrides: RationalCosetCenterConstructorParamsOverrides,
) -> RationalCosetCenterConstructorParams {
    RationalCosetCenterConstructorParams {
        numerator: overrides.numerator.unwrap_or(-5_i128),
        denominator: overrides
            .denominator
            .unwrap_or(C12_REISSUE_HALF_STD_DENOMINATOR),
    }
}

/// Builds a real validated [`RationalCosetCenter`] via [`RationalCosetCenter::try_new`].
pub fn build_rational_coset_center(
    overrides: RationalCosetCenterConstructorParamsOverrides,
) -> RationalCosetCenter {
    RationalCosetCenter::try_new(build_rational_coset_center_constructor_params(overrides))
        .expect("built RationalCosetCenterConstructorParams satisfy coset center bounds")
}

/// Optional field overrides for [`build_coset_scalar_sample_constructor_params`] and [`build_coset_scalar_sample`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CosetScalarSampleConstructorParamsOverrides {
    /// Optional replacement signed integer sample (`-3` by default).
    pub value: Option<i64>,
}

/// Builds valid [`CosetScalarSampleConstructorParams`] (`-3` by default).
pub fn build_coset_scalar_sample_constructor_params(
    overrides: CosetScalarSampleConstructorParamsOverrides,
) -> CosetScalarSampleConstructorParams {
    CosetScalarSampleConstructorParams {
        value: overrides.value.unwrap_or(-3_i64),
    }
}

/// Builds a real validated [`CosetScalarSample`] via [`CosetScalarSample::try_new`].
pub fn build_coset_scalar_sample(
    overrides: CosetScalarSampleConstructorParamsOverrides,
) -> CosetScalarSample {
    CosetScalarSample::try_new(build_coset_scalar_sample_constructor_params(overrides))
        .expect("built CosetScalarSampleConstructorParams exclude i64::MIN")
}

/// Optional field overrides for [`build_coset_scalar_samples_constructor_params`] and [`build_coset_scalar_samples`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CosetScalarSamplesConstructorParamsOverrides {
    /// Optional replacement non-empty signed integer sample vector.
    pub samples: Option<Vec<i64>>,
}

/// Builds valid [`CosetScalarSamplesConstructorParams`] (`4` bounded samples by default).
pub fn build_coset_scalar_samples_constructor_params(
    overrides: CosetScalarSamplesConstructorParamsOverrides,
) -> CosetScalarSamplesConstructorParams {
    CosetScalarSamplesConstructorParams {
        samples: overrides
            .samples
            .unwrap_or_else(|| vec![-3_i64, 0_i64, 2_i64, 5_i64]),
    }
}

/// Builds a real validated [`CosetScalarSamples`] via [`CosetScalarSamples::try_new`].
pub fn build_coset_scalar_samples(
    overrides: CosetScalarSamplesConstructorParamsOverrides,
) -> CosetScalarSamples {
    CosetScalarSamples::try_new(build_coset_scalar_samples_constructor_params(overrides)).expect(
        "built CosetScalarSamplesConstructorParams satisfy batch bounds and exclude i64::MIN",
    )
}

/// Optional overrides for [`build_discrete_gaussian_engine_constructor_params`] and [`build_discrete_gaussian_engine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DiscreteGaussianEngineConstructorParamsOverrides;

/// Builds [`DiscreteGaussianEngineConstructorParams`].
pub fn build_discrete_gaussian_engine_constructor_params(
    _overrides: DiscreteGaussianEngineConstructorParamsOverrides,
) -> DiscreteGaussianEngineConstructorParams {
    DiscreteGaussianEngineConstructorParams
}

/// Builds a real [`DiscreteGaussianEngine`] via [`DiscreteGaussianEngine::new`].
pub fn build_discrete_gaussian_engine(
    overrides: DiscreteGaussianEngineConstructorParamsOverrides,
) -> DiscreteGaussianEngine {
    DiscreteGaussianEngine::new(build_discrete_gaussian_engine_constructor_params(overrides))
}

/// Parameters for deterministic `SHAKE256`-seeded [`build_seeded_rational_coset_centers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeededRationalCosetCentersParams {
    /// Number of [`RationalCosetCenter`] entries to generate (`1..=MAX_BATCH_SCALAR_COUNT`).
    pub count: usize,
    /// Shared positive denominator in `1..=MAX_COSET_CENTER_DENOMINATOR` (`2` by default for `-b_1 / 2`).
    pub denominator: u64,
    /// Inclusive bound on `|numerator|` (`numerators ∈ [-max_abs_numerator, max_abs_numerator]`).
    pub max_abs_numerator: u64,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample draws.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_seeded_rational_coset_centers_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeededRationalCosetCentersParamsOverrides {
    /// Optional replacement `count` (`RING_DEGREE_PRIMARY = 256` by default).
    pub count: Option<usize>,
    /// Optional replacement `denominator` (`2` by default).
    pub denominator: Option<u64>,
    /// Optional replacement `max_abs_numerator` (`1_000_000` by default).
    pub max_abs_numerator: Option<u64>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`SeededRationalCosetCentersParams`].
pub fn build_seeded_rational_coset_centers_params(
    overrides: SeededRationalCosetCentersParamsOverrides,
) -> SeededRationalCosetCentersParams {
    SeededRationalCosetCentersParams {
        count: overrides.count.unwrap_or(RING_DEGREE_PRIMARY),
        denominator: overrides
            .denominator
            .unwrap_or(C12_REISSUE_HALF_STD_DENOMINATOR),
        max_abs_numerator: overrides.max_abs_numerator.unwrap_or(1_000_000),
        seed: overrides
            .seed
            .unwrap_or(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Builds a deterministic vector of [`RationalCosetCenter`] values sampled from `tiny_keccak::Shake::v256`.
pub fn build_seeded_rational_coset_centers(
    params: SeededRationalCosetCentersParams,
) -> Vec<RationalCosetCenter> {
    let count = params.count.clamp(1, MAX_BATCH_SCALAR_COUNT);
    let denominator = params.denominator.clamp(1, MAX_COSET_CENTER_DENOMINATOR);
    let bound = u128::from(params.max_abs_numerator);
    let span = bound
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
        .expect("2 * u64 + 1 fits in u128");

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.discrete_gaussian.seeded_coset_centers.v1");
    shake.update(&u64::try_from(count).expect("count fits u64").to_le_bytes());
    shake.update(&denominator.to_le_bytes());
    shake.update(&params.max_abs_numerator.to_le_bytes());
    shake.update(&params.seed);
    shake.update(&params.sample_index.to_le_bytes());

    let mut centers = Vec::with_capacity(count);
    let mut word_bytes = [0_u8; 16];
    for _ in 0..count {
        shake.squeeze(&mut word_bytes);
        let raw = u128::from_le_bytes(word_bytes);
        let offset = raw.checked_rem(span).unwrap_or(0);
        let offset_i128 = i128::try_from(offset).expect("offset <= 2 * u64::MAX fits i128");
        let bound_i128 = i128::from(params.max_abs_numerator);
        let numerator = offset_i128
            .checked_sub(bound_i128)
            .expect("[-bound, bound] fits i128");
        centers.push(
            RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                numerator,
                denominator,
            })
            .expect("seeded coset center satisfies RationalCosetCenter bounds"),
        );
    }
    centers
}
