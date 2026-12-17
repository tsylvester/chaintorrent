//! Test-support `Overrides` and `build_*` builders for 2-column hint bundles and pre-effect move-recovery errors in
//! [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT,
    DiscreteGaussianEngineConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    LatticeRingEngine, LatticeRingEngineConstructorParams, RingPolynomial, SignedPolynomial,
    SignedPolynomialConstructorParamsOverrides, build_signed_polynomial,
};

use super::interface::{
    DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF, MAX_BEZOUT_SPECTRAL_TRIALS, Mp12ErasedRzHintBundle,
    Mp12ErasedRzHintBundleConstructorParams, Mp12GadgetDescriptor, Mp12OnlineSampleError,
    Mp12Perturbation, Mp12PlantedBezoutHintBundle, Mp12PlantedBezoutHintBundleConstructorParams,
    Mp12SingleUseCoinError, Mp12TrapdoorDistribution, Mp12TrapdoorError,
    RecoveredOnlineSampleInputs,
};
use super::interface_ops::{
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload, IMp12TrapdoorCapability,
    PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload,
};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12PerturbationConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    build_mp12_gadget_descriptor, build_mp12_perturbation, build_mp12_public_parity_matrix,
    build_mp12_trapdoor_engine,
};

/// Optional field overrides for [`build_mp12_erased_rz_hint_bundle_constructor_params`] and [`build_mp12_erased_rz_hint_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12ErasedRzHintBundleConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `a1_columns`.
    pub a1_columns: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `z_top`.
    pub z_top: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `m2`.
    pub m2: Option<SignedPolynomial>,
}

/// Builds valid [`Mp12ErasedRzHintBundleConstructorParams`] from a real `generate_erased_rz_hint_columns` run.
pub fn build_mp12_erased_rz_hint_bundle_constructor_params(
    overrides: Mp12ErasedRzHintBundleConstructorParamsOverrides,
) -> Mp12ErasedRzHintBundleConstructorParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let parity_matrix =
        build_mp12_public_parity_matrix(Mp12PublicParityMatrixConstructorParamsOverrides {
            descriptor: Some(descriptor.clone()),
            ..Default::default()
        });
    let mut m2_coeffs = vec![0_i64; descriptor.degree().degree()];
    m2_coeffs[0] = DEFAULT_M2_CONST_COEFF;
    m2_coeffs[1] = DEFAULT_M2_X_COEFF;
    let default_m2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(descriptor.degree()),
        coefficients: Some(m2_coeffs),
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
        .generate_erased_rz_hint_columns(
            GenerateErasedRzHintColumnsParams {
                rz_distribution: Mp12TrapdoorDistribution::CenteredBinomialEta2,
            },
            GenerateErasedRzHintColumnsPayload {
                parity_matrix: &parity_matrix,
                m2: &default_m2,
                rz_seed: &seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default generate_erased_rz_hint_columns produces valid hint bundle")
        .hint_bundle;
    Mp12ErasedRzHintBundleConstructorParams {
        descriptor,
        a1_columns: overrides
            .a1_columns
            .unwrap_or_else(|| generated.a1_columns().to_vec()),
        z_top: overrides
            .z_top
            .unwrap_or_else(|| generated.z_top().to_vec()),
        m2: overrides.m2.unwrap_or_else(|| generated.m2().clone()),
    }
}

/// Builds a real validated [`Mp12ErasedRzHintBundle`] via [`Mp12ErasedRzHintBundle::try_new`].
pub fn build_mp12_erased_rz_hint_bundle(
    overrides: Mp12ErasedRzHintBundleConstructorParamsOverrides,
) -> Mp12ErasedRzHintBundle {
    Mp12ErasedRzHintBundle::try_new(build_mp12_erased_rz_hint_bundle_constructor_params(
        overrides,
    ))
    .expect("built Mp12ErasedRzHintBundleConstructorParams satisfy 2-column hint invariants")
}

/// Optional field overrides for [`build_mp12_planted_bezout_hint_bundle_constructor_params`] and [`build_mp12_planted_bezout_hint_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12PlantedBezoutHintBundleConstructorParamsOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `a1_columns`.
    pub a1_columns: Option<Vec<Vec<RingPolynomial>>>,
    /// Optional replacement `d_tilde`.
    pub d_tilde: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `bezout_one_plus_fg`.
    pub bezout_one_plus_fg: Option<SignedPolynomial>,
    /// Optional replacement `bezout_f`.
    pub bezout_f: Option<SignedPolynomial>,
    /// Optional replacement `gram_polynomial`.
    pub gram_polynomial: Option<SignedPolynomial>,
}

/// Builds valid [`Mp12PlantedBezoutHintBundleConstructorParams`] from a real `plant_bezout_hint_columns` run.
pub fn build_mp12_planted_bezout_hint_bundle_constructor_params(
    overrides: Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
) -> Mp12PlantedBezoutHintBundleConstructorParams {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let parity_matrix =
        build_mp12_public_parity_matrix(Mp12PublicParityMatrixConstructorParamsOverrides {
            descriptor: Some(descriptor.clone()),
            ..Default::default()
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
        .plant_bezout_hint_columns(
            PlantBezoutHintColumnsParams {
                d_tilde_ternary_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
                fg_ternary_weight: BEZOUT_FG_TERNARY_WEIGHT,
                spectral_ratio_bound: None,
                max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
            },
            PlantBezoutHintColumnsPayload {
                parity_matrix: &parity_matrix,
                seed: &seed,
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default plant_bezout_hint_columns produces valid hint bundle")
        .hint_bundle;
    Mp12PlantedBezoutHintBundleConstructorParams {
        descriptor,
        a1_columns: overrides
            .a1_columns
            .unwrap_or_else(|| generated.a1_columns().to_vec()),
        d_tilde: overrides
            .d_tilde
            .unwrap_or_else(|| generated.d_tilde().to_vec()),
        bezout_one_plus_fg: overrides
            .bezout_one_plus_fg
            .unwrap_or_else(|| generated.bezout_one_plus_fg().clone()),
        bezout_f: overrides
            .bezout_f
            .unwrap_or_else(|| generated.bezout_f().clone()),
        gram_polynomial: overrides
            .gram_polynomial
            .unwrap_or_else(|| generated.gram_polynomial().clone()),
    }
}

/// Builds a real validated [`Mp12PlantedBezoutHintBundle`] via [`Mp12PlantedBezoutHintBundle::try_new`].
pub fn build_mp12_planted_bezout_hint_bundle(
    overrides: Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
) -> Mp12PlantedBezoutHintBundle {
    Mp12PlantedBezoutHintBundle::try_new(build_mp12_planted_bezout_hint_bundle_constructor_params(
        overrides,
    ))
    .expect("built Mp12PlantedBezoutHintBundleConstructorParams satisfy Planted-Bezout invariants")
}

/// Optional field overrides for [`build_mp12_single_use_coin_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mp12SingleUseCoinErrorOverrides {
    /// Optional replacement `reason` (`EmptyDomainTag` by default).
    pub reason: Option<Mp12TrapdoorError>,
    /// Optional replacement move-only `unconsumed_coin`.
    pub unconsumed_coin: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`Mp12SingleUseCoinError`] instance.
pub fn build_mp12_single_use_coin_error(
    overrides: Mp12SingleUseCoinErrorOverrides,
) -> Mp12SingleUseCoinError {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    Mp12SingleUseCoinError {
        reason: overrides
            .reason
            .unwrap_or(Mp12TrapdoorError::EmptyDomainTag),
        unconsumed_coin: Box::new(overrides.unconsumed_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        })),
    }
}

/// Optional field overrides for [`build_recovered_online_sample_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveredOnlineSampleInputsOverrides {
    /// Optional replacement move-only `perturbation`.
    pub perturbation: Option<Mp12Perturbation>,
    /// Optional replacement move-only `online_coin`.
    pub online_coin: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`RecoveredOnlineSampleInputs`] instance.
pub fn build_recovered_online_sample_inputs(
    overrides: RecoveredOnlineSampleInputsOverrides,
) -> RecoveredOnlineSampleInputs {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    RecoveredOnlineSampleInputs {
        perturbation: overrides.perturbation.unwrap_or_else(|| {
            build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default())
        }),
        online_coin: overrides.online_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        }),
    }
}

/// Optional field overrides for [`build_mp12_online_sample_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mp12OnlineSampleErrorOverrides {
    /// Optional replacement `reason` (`EmptyDomainTag` by default).
    pub reason: Option<Mp12TrapdoorError>,
    /// Optional replacement move-only `unconsumed`.
    pub unconsumed: Option<RecoveredOnlineSampleInputs>,
}

/// Builds a valid move-only [`Mp12OnlineSampleError`] instance.
pub fn build_mp12_online_sample_error(
    overrides: Mp12OnlineSampleErrorOverrides,
) -> Mp12OnlineSampleError {
    Mp12OnlineSampleError {
        reason: overrides
            .reason
            .unwrap_or(Mp12TrapdoorError::EmptyDomainTag),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_recovered_online_sample_inputs(RecoveredOnlineSampleInputsOverrides::default())
        })),
    }
}
