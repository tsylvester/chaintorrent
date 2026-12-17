//! Test-support `Overrides` and `build_*` builders for `expand_a_bar_prime`, `gen_trap`, 2-column hint generation,
//! relation verification, and `sample_g` operation types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    LatticeRingEngine, LatticeRingEngineConstructorParams, RingPolynomial,
    SeededRingPolynomialParams, SignedPolynomial, build_seeded_ring_polynomial,
};

use super::interface::{
    MAX_BEZOUT_SPECTRAL_TRIALS, Mp12ErasedRzHintBundle, Mp12GadgetDescriptor, Mp12HintBundleRef,
    Mp12PlantedBezoutHintBundle, Mp12PublicParityMatrix, Mp12TrapdoorDistribution,
    Mp12TrapdoorSecret, SpectralRatioBound, TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::interface_ops::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, ExpandABarPrimeSuccessReturn, GenTrapParams,
    GenTrapPayload, GenTrapSuccessReturn, GenerateErasedRzHintColumnsParams,
    GenerateErasedRzHintColumnsPayload, GenerateErasedRzHintColumnsSuccessReturn,
    IMp12TrapdoorCapability, PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload,
    PlantBezoutHintColumnsSuccessReturn, SampleGParams, SampleGPayload, SampleGSuccessReturn,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
    VerifyHintKernelRelationSuccessReturn, VerifyTrapdoorRelationParams,
    VerifyTrapdoorRelationPayload, VerifyTrapdoorRelationSuccessReturn,
};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_SEED_A_BAR, DEFAULT_MP12_TRANSCRIPT_CONTEXT,
    DEFAULT_MP12_TRAPDOOR_TEST_SEED, Mp12ErasedRzHintBundleConstructorParamsOverrides,
    Mp12GadgetDescriptorConstructorParamsOverrides,
    Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    Mp12TrapdoorSecretConstructorParamsOverrides, build_mp12_erased_rz_hint_bundle,
    build_mp12_gadget_descriptor, build_mp12_planted_bezout_hint_bundle,
    build_mp12_public_parity_matrix, build_mp12_trapdoor_engine, build_mp12_trapdoor_secret,
};

/// Optional overrides for [`build_expand_a_bar_prime_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandABarPrimeParamsOverrides {
    /// Optional replacement [`Mp12GadgetDescriptor`].
    pub descriptor: Option<Mp12GadgetDescriptor>,
}

/// Builds [`ExpandABarPrimeParams`].
pub fn build_expand_a_bar_prime_params(
    overrides: ExpandABarPrimeParamsOverrides,
) -> ExpandABarPrimeParams {
    ExpandABarPrimeParams {
        descriptor: overrides.descriptor.unwrap_or_else(|| {
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_expand_a_bar_prime_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExpandABarPrimePayloadOverrides;

/// Builds [`ExpandABarPrimePayload`], taking borrowed `seed_a_bar` and `transcript_context` in field order ahead of `overrides`.
pub fn build_expand_a_bar_prime_payload<'a>(
    seed_a_bar: &'a [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    transcript_context: &'a [u8],
    _overrides: ExpandABarPrimePayloadOverrides,
) -> ExpandABarPrimePayload<'a> {
    ExpandABarPrimePayload {
        seed_a_bar,
        transcript_context,
    }
}

/// Optional overrides for [`build_expand_a_bar_prime_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandABarPrimeSuccessReturnOverrides {
    /// Optional replacement `a_bar_prime_rows`.
    pub a_bar_prime_rows: Option<Vec<Vec<RingPolynomial>>>,
}

/// Builds [`ExpandABarPrimeSuccessReturn`].
pub fn build_expand_a_bar_prime_success_return(
    overrides: ExpandABarPrimeSuccessReturnOverrides,
) -> ExpandABarPrimeSuccessReturn {
    let a_bar_prime_rows = overrides.a_bar_prime_rows.unwrap_or_else(|| {
        let engine = build_mp12_trapdoor_engine(
            LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
            Mp12TrapdoorEngineConstructorParamsOverrides::default(),
        );
        let descriptor =
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default());
        engine
            .expand_a_bar_prime(
                ExpandABarPrimeParams { descriptor },
                ExpandABarPrimePayload {
                    seed_a_bar: &DEFAULT_MP12_SEED_A_BAR,
                    transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default expand_a_bar_prime succeeds")
            .a_bar_prime_rows
    });
    ExpandABarPrimeSuccessReturn { a_bar_prime_rows }
}

/// Optional overrides for [`build_gen_trap_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenTrapParamsOverrides {
    /// Optional replacement [`Mp12GadgetDescriptor`].
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement [`Mp12TrapdoorDistribution`].
    pub distribution: Option<Mp12TrapdoorDistribution>,
}

/// Builds [`GenTrapParams`] defaulting to `ZeroCenteredGaussian` (`σ = 3 / 2 = 1.5`).
pub fn build_gen_trap_params(overrides: GenTrapParamsOverrides) -> GenTrapParams {
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    GenTrapParams {
        descriptor: overrides.descriptor.unwrap_or_else(|| {
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
        }),
        distribution: overrides
            .distribution
            .unwrap_or(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width }),
    }
}

/// Optional overrides for [`build_gen_trap_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GenTrapPayloadOverrides;

/// Builds [`GenTrapPayload`], taking borrowed `seed`, `domain_tag`, and `transcript_context` in field order ahead of `overrides`.
pub fn build_gen_trap_payload<'a>(
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: GenTrapPayloadOverrides,
) -> GenTrapPayload<'a> {
    GenTrapPayload {
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_gen_trap_success_return`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GenTrapSuccessReturnOverrides {
    /// Optional replacement `parity_matrix`.
    pub parity_matrix: Option<Mp12PublicParityMatrix>,
    /// Optional replacement `trapdoor`.
    pub trapdoor: Option<Mp12TrapdoorSecret>,
}

/// Builds [`GenTrapSuccessReturn`].
pub fn build_gen_trap_success_return(
    overrides: GenTrapSuccessReturnOverrides,
) -> GenTrapSuccessReturn {
    GenTrapSuccessReturn {
        parity_matrix: overrides.parity_matrix.unwrap_or_else(|| {
            build_mp12_public_parity_matrix(
                Mp12PublicParityMatrixConstructorParamsOverrides::default(),
            )
        }),
        trapdoor: overrides.trapdoor.unwrap_or_else(|| {
            build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_generate_erased_rz_hint_columns_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GenerateErasedRzHintColumnsParamsOverrides {
    /// Optional replacement `rz_distribution`.
    pub rz_distribution: Option<Mp12TrapdoorDistribution>,
}

/// Builds [`GenerateErasedRzHintColumnsParams`] defaulting to `CenteredBinomialEta2`.
pub fn build_generate_erased_rz_hint_columns_params(
    overrides: GenerateErasedRzHintColumnsParamsOverrides,
) -> GenerateErasedRzHintColumnsParams {
    GenerateErasedRzHintColumnsParams {
        rz_distribution: overrides
            .rz_distribution
            .unwrap_or(Mp12TrapdoorDistribution::CenteredBinomialEta2),
    }
}

/// Optional overrides for [`build_generate_erased_rz_hint_columns_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GenerateErasedRzHintColumnsPayloadOverrides;

/// Builds [`GenerateErasedRzHintColumnsPayload`], taking borrowed inputs in field order ahead of `overrides`.
pub fn build_generate_erased_rz_hint_columns_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    m2: &'a SignedPolynomial,
    rz_seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: GenerateErasedRzHintColumnsPayloadOverrides,
) -> GenerateErasedRzHintColumnsPayload<'a> {
    GenerateErasedRzHintColumnsPayload {
        parity_matrix,
        m2,
        rz_seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_generate_erased_rz_hint_columns_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerateErasedRzHintColumnsSuccessReturnOverrides {
    /// Optional replacement `hint_bundle`.
    pub hint_bundle: Option<Mp12ErasedRzHintBundle>,
}

/// Builds [`GenerateErasedRzHintColumnsSuccessReturn`].
pub fn build_generate_erased_rz_hint_columns_success_return(
    overrides: GenerateErasedRzHintColumnsSuccessReturnOverrides,
) -> GenerateErasedRzHintColumnsSuccessReturn {
    GenerateErasedRzHintColumnsSuccessReturn {
        hint_bundle: overrides.hint_bundle.unwrap_or_else(|| {
            build_mp12_erased_rz_hint_bundle(
                Mp12ErasedRzHintBundleConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional overrides for [`build_plant_bezout_hint_columns_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlantBezoutHintColumnsParamsOverrides {
    /// Optional replacement `d_tilde_ternary_weight` (`BEZOUT_D_TILDE_TERNARY_WEIGHT = 8` by default).
    pub d_tilde_ternary_weight: Option<usize>,
    /// Optional replacement `fg_ternary_weight` (`BEZOUT_FG_TERNARY_WEIGHT = 32` by default).
    pub fg_ternary_weight: Option<usize>,
    /// Optional replacement `spectral_ratio_bound` (`None` by default).
    pub spectral_ratio_bound: Option<Option<SpectralRatioBound>>,
    /// Optional replacement `max_trials` (`MAX_BEZOUT_SPECTRAL_TRIALS` by default).
    pub max_trials: Option<u32>,
}

/// Builds [`PlantBezoutHintColumnsParams`].
pub fn build_plant_bezout_hint_columns_params(
    overrides: PlantBezoutHintColumnsParamsOverrides,
) -> PlantBezoutHintColumnsParams {
    PlantBezoutHintColumnsParams {
        d_tilde_ternary_weight: overrides
            .d_tilde_ternary_weight
            .unwrap_or(BEZOUT_D_TILDE_TERNARY_WEIGHT),
        fg_ternary_weight: overrides
            .fg_ternary_weight
            .unwrap_or(BEZOUT_FG_TERNARY_WEIGHT),
        spectral_ratio_bound: overrides.spectral_ratio_bound.unwrap_or(None),
        max_trials: overrides.max_trials.unwrap_or(MAX_BEZOUT_SPECTRAL_TRIALS),
    }
}

/// Optional overrides for [`build_plant_bezout_hint_columns_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlantBezoutHintColumnsPayloadOverrides;

/// Builds [`PlantBezoutHintColumnsPayload`], taking borrowed inputs in field order ahead of `overrides`.
pub fn build_plant_bezout_hint_columns_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: PlantBezoutHintColumnsPayloadOverrides,
) -> PlantBezoutHintColumnsPayload<'a> {
    PlantBezoutHintColumnsPayload {
        parity_matrix,
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_plant_bezout_hint_columns_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlantBezoutHintColumnsSuccessReturnOverrides {
    /// Optional replacement `hint_bundle`.
    pub hint_bundle: Option<Mp12PlantedBezoutHintBundle>,
    /// Optional replacement `trials_used` (`1` by default).
    pub trials_used: Option<u32>,
}

/// Builds [`PlantBezoutHintColumnsSuccessReturn`].
pub fn build_plant_bezout_hint_columns_success_return(
    overrides: PlantBezoutHintColumnsSuccessReturnOverrides,
) -> PlantBezoutHintColumnsSuccessReturn {
    PlantBezoutHintColumnsSuccessReturn {
        hint_bundle: overrides.hint_bundle.unwrap_or_else(|| {
            build_mp12_planted_bezout_hint_bundle(
                Mp12PlantedBezoutHintBundleConstructorParamsOverrides::default(),
            )
        }),
        trials_used: overrides.trials_used.unwrap_or(1),
    }
}

/// Optional overrides for [`build_verify_trapdoor_relation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTrapdoorRelationParamsOverrides;

/// Builds [`VerifyTrapdoorRelationParams`].
pub fn build_verify_trapdoor_relation_params(
    _overrides: VerifyTrapdoorRelationParamsOverrides,
) -> VerifyTrapdoorRelationParams {
    VerifyTrapdoorRelationParams
}

/// Optional overrides for [`build_verify_trapdoor_relation_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTrapdoorRelationPayloadOverrides;

/// Builds [`VerifyTrapdoorRelationPayload`], taking borrowed inputs in field order ahead of `overrides`.
pub fn build_verify_trapdoor_relation_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    trapdoor: &'a Mp12TrapdoorSecret,
    transcript_context: &'a [u8],
    _overrides: VerifyTrapdoorRelationPayloadOverrides,
) -> VerifyTrapdoorRelationPayload<'a> {
    VerifyTrapdoorRelationPayload {
        parity_matrix,
        trapdoor,
        transcript_context,
    }
}

/// Optional overrides for [`build_verify_trapdoor_relation_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTrapdoorRelationSuccessReturnOverrides {
    /// Optional replacement `verified_columns`.
    pub verified_columns: Option<usize>,
}

/// Builds [`VerifyTrapdoorRelationSuccessReturn`].
pub fn build_verify_trapdoor_relation_success_return(
    overrides: VerifyTrapdoorRelationSuccessReturnOverrides,
) -> VerifyTrapdoorRelationSuccessReturn {
    let default_cols =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
            .gadget_columns();
    VerifyTrapdoorRelationSuccessReturn {
        verified_columns: overrides.verified_columns.unwrap_or(default_cols),
    }
}

/// Optional overrides for [`build_verify_hint_kernel_relation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyHintKernelRelationParamsOverrides;

/// Builds [`VerifyHintKernelRelationParams`].
pub fn build_verify_hint_kernel_relation_params(
    _overrides: VerifyHintKernelRelationParamsOverrides,
) -> VerifyHintKernelRelationParams {
    VerifyHintKernelRelationParams
}

/// Optional overrides for [`build_verify_hint_kernel_relation_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyHintKernelRelationPayloadOverrides;

/// Builds [`VerifyHintKernelRelationPayload`], taking borrowed `parity_matrix` and `hint_bundle` in field order ahead of `overrides`.
pub fn build_verify_hint_kernel_relation_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    hint_bundle: Mp12HintBundleRef<'a>,
    _overrides: VerifyHintKernelRelationPayloadOverrides,
) -> VerifyHintKernelRelationPayload<'a> {
    VerifyHintKernelRelationPayload {
        parity_matrix,
        hint_bundle,
    }
}

/// Optional overrides for [`build_verify_hint_kernel_relation_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyHintKernelRelationSuccessReturnOverrides {
    /// Optional replacement `verified_rows`.
    pub verified_rows: Option<usize>,
}

/// Builds [`VerifyHintKernelRelationSuccessReturn`].
pub fn build_verify_hint_kernel_relation_success_return(
    overrides: VerifyHintKernelRelationSuccessReturnOverrides,
) -> VerifyHintKernelRelationSuccessReturn {
    let default_rows =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
            .module_rank();
    VerifyHintKernelRelationSuccessReturn {
        verified_rows: overrides.verified_rows.unwrap_or(default_rows),
    }
}

/// Optional overrides for [`build_sample_g_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleGParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
}

/// Builds [`SampleGParams`].
pub fn build_sample_g_params(overrides: SampleGParamsOverrides) -> SampleGParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let gadget_width = overrides.gadget_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(descriptor.gadget_base().saturating_add(1)),
            denominator: Some(1),
        })
    });
    SampleGParams {
        descriptor,
        gadget_width,
    }
}

/// Optional overrides for [`build_sample_g_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleGPayloadOverrides;

/// Builds [`SampleGPayload`], taking borrowed inputs in field order ahead of `overrides`.
pub fn build_sample_g_payload<'a>(
    syndrome: &'a [RingPolynomial],
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    _overrides: SampleGPayloadOverrides,
) -> SampleGPayload<'a> {
    SampleGPayload {
        syndrome,
        seed,
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_g_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleGSuccessReturnOverrides {
    /// Optional replacement `gadget_preimage`.
    pub gadget_preimage: Option<Vec<SignedPolynomial>>,
}

/// Builds [`SampleGSuccessReturn`].
pub fn build_sample_g_success_return(
    overrides: SampleGSuccessReturnOverrides,
) -> SampleGSuccessReturn {
    let gadget_preimage = overrides.gadget_preimage.unwrap_or_else(|| {
        let params = build_sample_g_params(SampleGParamsOverrides::default());
        let syndrome: Vec<RingPolynomial> = (0..params.descriptor.module_rank())
            .map(|row| {
                build_seeded_ring_polynomial(SeededRingPolynomialParams {
                    ring: params.descriptor.ring().clone(),
                    seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
                    sample_index: u64::try_from(row).expect("row fits in u64"),
                })
            })
            .collect();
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
        engine
            .sample_g(
                params,
                SampleGPayload {
                    syndrome: &syndrome,
                    seed: &seed,
                    domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                    transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default sample_g succeeds")
            .gadget_preimage
    });
    SampleGSuccessReturn { gadget_preimage }
}
