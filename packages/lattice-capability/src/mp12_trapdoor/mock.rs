//! Reusable `test-support` builders and `Overrides` structs for [`super`] owned `[MP12]` value types, engine, and
//! move-recovery errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    C12_TRAPDOOR_STD_DENOMINATOR, C12_TRAPDOOR_STD_NUMERATOR,
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET2_P, LatticeRingEngine, LatticeRingEngineConstructorParams,
    PrimeRingDescriptor, PrimeRingDescriptorConstructorParamsOverrides, RingPolynomial,
    SignedPolynomial, build_prime_ring_descriptor,
};

use super::interface::{
    DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_DENOMINATOR, DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_NUMERATOR,
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams,
    Mp12Perturbation, Mp12PerturbationConstructorParams, Mp12PublicParityMatrix,
    Mp12PublicParityMatrixConstructorParams, Mp12TrapdoorDistribution, Mp12TrapdoorSecret,
    Mp12TrapdoorSecretConstructorParams, SpectralRatioBound, SpectralRatioBoundConstructorParams,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::interface_ops::{
    GenTrapParams, GenTrapPayload, IMp12TrapdoorCapability, Mp12TrapdoorEngine,
    Mp12TrapdoorEngineConstructorParams, SamplePerturbationParams, SamplePerturbationPayload,
};
pub use super::mock_bundles_and_recovery::{
    Mp12ErasedRzHintBundleConstructorParamsOverrides, Mp12OnlineSampleErrorOverrides,
    Mp12PlantedBezoutHintBundleConstructorParamsOverrides, Mp12SingleUseCoinErrorOverrides,
    RecoveredOnlineSampleInputsOverrides, build_mp12_erased_rz_hint_bundle,
    build_mp12_erased_rz_hint_bundle_constructor_params, build_mp12_online_sample_error,
    build_mp12_planted_bezout_hint_bundle,
    build_mp12_planted_bezout_hint_bundle_constructor_params, build_mp12_single_use_coin_error,
    build_recovered_online_sample_inputs,
};

/// Internal `32`-byte deterministic seed for `[MP12]` test-support fixtures.
pub(super) const DEFAULT_MP12_TRAPDOOR_TEST_SEED: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x4D, 0x50, 0x31, 0x32,
    0x54, 0x72, 0x61, 0x70, 0x64, 0x6F, 0x6F, 0x72, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x01, 0x02,
];

/// Internal `32`-byte public `seed_a_bar` array used in standalone parity-matrix and trapdoor builders.
pub(super) const DEFAULT_MP12_SEED_A_BAR: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] = [
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10,
];

/// Internal caller `domain_tag` slice used across `mp12_trapdoor` test-support fixtures.
pub(super) const DEFAULT_MP12_DOMAIN_TAG: &[u8] =
    b"chaintorrent.lattice_capability.mp12_trapdoor.v1";

/// Internal public `transcript_context` slice used across `mp12_trapdoor` test-support fixtures.
pub(super) const DEFAULT_MP12_TRANSCRIPT_CONTEXT: &[u8] =
    b"default-mp12-trapdoor-transcript-context";

/// Internal module rank `ν = 2` for compact deterministic test-support fixtures.
pub(super) const DEFAULT_MP12_TEST_RANK: usize = 2;

/// Internal integer gadget base `b = 64` (`E93`) for compact deterministic test-support fixtures.
pub(super) const DEFAULT_MP12_TEST_GADGET_BASE: u64 = 64;

/// Computes an integer spherical target width numerator `s` above the Schur-complement Cholesky threshold for `trapdoor` and `gadget_width`.
pub(super) fn schur_target_width_numerator(
    trapdoor: &Mp12TrapdoorSecret,
    gadget_width: GaussianWidth,
) -> u64 {
    let s1_sq_ceil = trapdoor
        .max_slot_s1_squared_q30()
        .wrapping_shr(30)
        .saturating_add(2);
    let s1_factor = s1_sq_ceil.isqrt().saturating_add(2);
    let sigma_g_ceil = u128::from(gadget_width.numerator())
        .checked_div(u128::from(gadget_width.denominator()))
        .unwrap_or(1)
        .saturating_add(2);
    let target_num_128 = sigma_g_ceil
        .saturating_mul(s1_factor)
        .saturating_mul(2)
        .saturating_add(16);
    u64::try_from(target_num_128).expect("target width fits in u64")
}

/// Optional field overrides for [`build_mp12_trapdoor_engine_constructor_params`] and [`build_mp12_trapdoor_engine`].
pub struct Mp12TrapdoorEngineConstructorParamsOverrides<R, G> {
    /// Optional replacement `ring_capability`.
    pub ring_capability: Option<R>,
    /// Optional replacement `gaussian_capability`.
    pub gaussian_capability: Option<G>,
}

impl<R, G> Default for Mp12TrapdoorEngineConstructorParamsOverrides<R, G> {
    fn default() -> Self {
        Self {
            ring_capability: None,
            gaussian_capability: None,
        }
    }
}

/// Builds [`Mp12TrapdoorEngineConstructorParams`], taking `ring_capability` and `gaussian_capability` handles ahead of `overrides`.
pub fn build_mp12_trapdoor_engine_constructor_params<R, G>(
    ring_capability: R,
    gaussian_capability: G,
    overrides: Mp12TrapdoorEngineConstructorParamsOverrides<R, G>,
) -> Mp12TrapdoorEngineConstructorParams<R, G> {
    Mp12TrapdoorEngineConstructorParams {
        ring_capability: overrides.ring_capability.unwrap_or(ring_capability),
        gaussian_capability: overrides.gaussian_capability.unwrap_or(gaussian_capability),
    }
}

/// Builds [`Mp12TrapdoorEngine`] via [`Mp12TrapdoorEngine::new`], taking capability handles ahead of `overrides`.
pub fn build_mp12_trapdoor_engine<R, G>(
    ring_capability: R,
    gaussian_capability: G,
    overrides: Mp12TrapdoorEngineConstructorParamsOverrides<R, G>,
) -> Mp12TrapdoorEngine<R, G>
where
    R: crate::ntt_ring::ILatticeRingCapability,
    G: crate::discrete_gaussian::IDiscreteGaussianCapability,
{
    Mp12TrapdoorEngine::new(build_mp12_trapdoor_engine_constructor_params(
        ring_capability,
        gaussian_capability,
        overrides,
    ))
}

/// Optional field overrides for [`build_mp12_gadget_descriptor_constructor_params`] and [`build_mp12_gadget_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12GadgetDescriptorConstructorParamsOverrides {
    /// Optional replacement `ring` (`Subring128`, `E77_SET2_P = 3_253` by default).
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `module_rank` (`2` by default).
    pub module_rank: Option<usize>,
    /// Optional replacement `gadget_base` (`64` by default).
    pub gadget_base: Option<u64>,
}

/// Builds valid [`Mp12GadgetDescriptorConstructorParams`].
pub fn build_mp12_gadget_descriptor_constructor_params(
    overrides: Mp12GadgetDescriptorConstructorParamsOverrides,
) -> Mp12GadgetDescriptorConstructorParams {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(E77_SET2_P),
        })
    });
    Mp12GadgetDescriptorConstructorParams {
        ring,
        module_rank: overrides.module_rank.unwrap_or(DEFAULT_MP12_TEST_RANK),
        gadget_base: overrides
            .gadget_base
            .unwrap_or(DEFAULT_MP12_TEST_GADGET_BASE),
    }
}

/// Builds a real validated [`Mp12GadgetDescriptor`] via [`Mp12GadgetDescriptor::try_new`].
pub fn build_mp12_gadget_descriptor(
    overrides: Mp12GadgetDescriptorConstructorParamsOverrides,
) -> Mp12GadgetDescriptor {
    Mp12GadgetDescriptor::try_new(build_mp12_gadget_descriptor_constructor_params(overrides))
        .expect("built Mp12GadgetDescriptorConstructorParams satisfy rank, base, and column bounds")
}

/// Optional field overrides for [`build_spectral_ratio_bound_constructor_params`] and [`build_spectral_ratio_bound`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SpectralRatioBoundConstructorParamsOverrides {
    /// Optional replacement `numerator` (`3` by default).
    pub numerator: Option<u64>,
    /// Optional replacement `denominator` (`2` by default).
    pub denominator: Option<u64>,
}

/// Builds valid [`SpectralRatioBoundConstructorParams`] (`3 / 2` by default).
pub fn build_spectral_ratio_bound_constructor_params(
    overrides: SpectralRatioBoundConstructorParamsOverrides,
) -> SpectralRatioBoundConstructorParams {
    SpectralRatioBoundConstructorParams {
        numerator: overrides
            .numerator
            .unwrap_or(DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_NUMERATOR),
        denominator: overrides
            .denominator
            .unwrap_or(DEFAULT_BEZOUT_MAX_SPECTRAL_RATIO_DENOMINATOR),
    }
}

/// Builds a real validated [`SpectralRatioBound`] via [`SpectralRatioBound::try_new`].
pub fn build_spectral_ratio_bound(
    overrides: SpectralRatioBoundConstructorParamsOverrides,
) -> SpectralRatioBound {
    SpectralRatioBound::try_new(build_spectral_ratio_bound_constructor_params(overrides))
        .expect("built SpectralRatioBoundConstructorParams satisfy rational >= 1 invariants")
}

/// Optional field overrides for [`build_mp12_public_parity_matrix_constructor_params`] and [`build_mp12_public_parity_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12PublicParityMatrixConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `seed_a_bar`.
    pub seed_a_bar: Option<[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH]>,
    /// Optional replacement `a_bar_prime_rows`.
    pub a_bar_prime_rows: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `a_gadget_rows`.
    pub a_gadget_rows: Option<Vec<Vec<RingPolynomial>>>,
}

/// Builds valid [`Mp12PublicParityMatrixConstructorParams`] generated from a real HNF `gen_trap` run on `descriptor`.
pub fn build_mp12_public_parity_matrix_constructor_params(
    overrides: Mp12PublicParityMatrixConstructorParamsOverrides,
) -> Mp12PublicParityMatrixConstructorParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let generated = engine
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution: Mp12TrapdoorDistribution::ZeroCenteredGaussian { width },
            },
            GenTrapPayload {
                seed: &seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default gen_trap produces valid Mp12PublicParityMatrix")
        .parity_matrix;
    Mp12PublicParityMatrixConstructorParams {
        descriptor,
        seed_a_bar: overrides.seed_a_bar.unwrap_or(*generated.seed_a_bar()),
        a_bar_prime_rows: overrides
            .a_bar_prime_rows
            .unwrap_or_else(|| generated.a_bar_prime_rows().to_vec()),
        a_gadget_rows: overrides
            .a_gadget_rows
            .unwrap_or_else(|| generated.a_gadget_rows().to_vec()),
    }
}

/// Builds a real validated [`Mp12PublicParityMatrix`] via [`Mp12PublicParityMatrix::try_new`].
pub fn build_mp12_public_parity_matrix(
    overrides: Mp12PublicParityMatrixConstructorParamsOverrides,
) -> Mp12PublicParityMatrix {
    Mp12PublicParityMatrix::try_new(build_mp12_public_parity_matrix_constructor_params(
        overrides,
    ))
    .expect(
        "built Mp12PublicParityMatrixConstructorParams satisfy HNF dimensions and ring alignment",
    )
}

/// Optional field overrides for [`build_mp12_trapdoor_secret_constructor_params`] and [`build_mp12_trapdoor_secret`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Mp12TrapdoorSecretConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `distribution`.
    pub distribution: Option<Mp12TrapdoorDistribution>,
    /// Optional replacement `seed_a_bar`.
    pub seed_a_bar: Option<[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH]>,
    /// Optional replacement `(2ν) × w` secret `r0_rows`.
    pub r0_rows: Option<Vec<Vec<SignedPolynomial>>>,
}

/// Builds valid [`Mp12TrapdoorSecretConstructorParams`] aligned with [`build_mp12_public_parity_matrix`] defaults.
pub fn build_mp12_trapdoor_secret_constructor_params(
    overrides: Mp12TrapdoorSecretConstructorParamsOverrides,
) -> Mp12TrapdoorSecretConstructorParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let distribution = overrides
        .distribution
        .unwrap_or(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width });
    let gen_distribution = if distribution.coefficient_tail_bound() <= MAX_TRAPDOOR_COEFF_ABS_BOUND
    {
        distribution
    } else {
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width }
    };
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let generated = engine
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution: gen_distribution,
            },
            GenTrapPayload {
                seed: &seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default gen_trap produces valid Mp12TrapdoorSecret")
        .trapdoor;
    Mp12TrapdoorSecretConstructorParams {
        descriptor,
        distribution,
        seed_a_bar: overrides.seed_a_bar.unwrap_or(*generated.seed_a_bar()),
        r0_rows: overrides
            .r0_rows
            .unwrap_or_else(|| generated.r0_rows().to_vec()),
    }
}

/// Builds a real validated [`Mp12TrapdoorSecret`] via [`Mp12TrapdoorSecret::try_new`].
pub fn build_mp12_trapdoor_secret(
    overrides: Mp12TrapdoorSecretConstructorParamsOverrides,
) -> Mp12TrapdoorSecret {
    Mp12TrapdoorSecret::try_new(build_mp12_trapdoor_secret_constructor_params(overrides))
        .expect("built Mp12TrapdoorSecretConstructorParams satisfy shape and tail-bound invariants")
}

/// Optional field overrides for [`build_mp12_perturbation_constructor_params`] and [`build_mp12_perturbation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12PerturbationConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `target_width`.
    pub target_width: Option<GaussianWidth>,
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `p1`.
    pub p1: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `p2`.
    pub p2: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `w_bar`.
    pub w_bar: Option<Vec<RingPolynomial>>,
    /// Optional replacement `w_gadget`.
    pub w_gadget: Option<Vec<RingPolynomial>>,
}

/// Builds valid [`Mp12PerturbationConstructorParams`] produced via `sample_perturbation` over aligned `(A_0, T_0)`.
pub fn build_mp12_perturbation_constructor_params(
    overrides: Mp12PerturbationConstructorParamsOverrides,
) -> Mp12PerturbationConstructorParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let parity_matrix =
        build_mp12_public_parity_matrix(Mp12PublicParityMatrixConstructorParamsOverrides {
            descriptor: Some(descriptor.clone()),
            ..Default::default()
        });
    let trapdoor = build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides {
        descriptor: Some(descriptor.clone()),
        ..Default::default()
    });
    let default_gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(descriptor.gadget_base().saturating_add(1)),
        denominator: Some(1),
    });
    let default_target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(schur_target_width_numerator(
            &trapdoor,
            default_gadget_width,
        )),
        denominator: Some(1),
    });
    let coin_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let perturbation_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: coin_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(coin_secret_form),
                secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
            },
        ))),
    });
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let sampled = engine
        .sample_perturbation(
            SamplePerturbationParams {
                gadget_width: default_gadget_width,
                target_width: default_target_width,
            },
            SamplePerturbationPayload {
                parity_matrix: &parity_matrix,
                trapdoor: &trapdoor,
                perturbation_coin,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default sample_perturbation produces valid Mp12Perturbation")
        .perturbation;

    Mp12PerturbationConstructorParams {
        descriptor,
        target_width: overrides.target_width.unwrap_or(default_target_width),
        gadget_width: overrides.gadget_width.unwrap_or(default_gadget_width),
        p1: overrides.p1.unwrap_or_else(|| sampled.p1().to_vec()),
        p2: overrides.p2.unwrap_or_else(|| sampled.p2().to_vec()),
        w_bar: overrides.w_bar.unwrap_or_else(|| sampled.w_bar().to_vec()),
        w_gadget: overrides
            .w_gadget
            .unwrap_or_else(|| sampled.w_gadget().to_vec()),
    }
}

/// Builds a real move-only [`Mp12Perturbation`] via [`Mp12Perturbation::try_new`].
pub fn build_mp12_perturbation(
    overrides: Mp12PerturbationConstructorParamsOverrides,
) -> Mp12Perturbation {
    Mp12Perturbation::try_new(build_mp12_perturbation_constructor_params(overrides))
        .expect("built Mp12PerturbationConstructorParams satisfy width, shape, and ring invariants")
}
