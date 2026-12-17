//! Unit tests proving `generate_erased_rz_hint_columns`, `plant_bezout_hint_columns`, and
//! `verify_hint_kernel_relation` branches, including collaborator fault propagation and trial budget exhaustion.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, DiscreteGaussianEngine,
    DiscreteGaussianEngineConstructorParams, DiscreteGaussianEngineConstructorParamsOverrides,
    DiscreteGaussianError, GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET2_P, LatticeRingEngine, LatticeRingEngineConstructorParams,
    LatticeRingError, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_ring_polynomial, build_signed_polynomial,
};

use super::interface::{
    DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF, MAX_BEZOUT_SPECTRAL_TRIALS,
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12HintBundleRef, Mp12TrapdoorDistribution, Mp12TrapdoorError,
};
use super::interface_ops::{IMp12TrapdoorCapability, VerifyHintKernelRelationSuccessReturn};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12ErasedRzHintBundleConstructorParamsOverrides,
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    SpectralRatioBoundConstructorParamsOverrides, build_mp12_erased_rz_hint_bundle,
    build_mp12_gadget_descriptor, build_mp12_trapdoor_engine, build_spectral_ratio_bound,
};
use super::mock_ops::{
    GenTrapParamsOverrides, GenTrapPayloadOverrides, GenerateErasedRzHintColumnsParamsOverrides,
    GenerateErasedRzHintColumnsPayloadOverrides, PlantBezoutHintColumnsParamsOverrides,
    PlantBezoutHintColumnsPayloadOverrides, VerifyHintKernelRelationParamsOverrides,
    VerifyHintKernelRelationPayloadOverrides, build_gen_trap_params, build_gen_trap_payload,
    build_generate_erased_rz_hint_columns_params, build_generate_erased_rz_hint_columns_payload,
    build_plant_bezout_hint_columns_params, build_plant_bezout_hint_columns_payload,
    build_verify_hint_kernel_relation_params, build_verify_hint_kernel_relation_payload,
};
use super::test_gentrap_and_hints::FaultyGaussianCapability;

/// Covers: CR-07, CR-08, E93, E94, BRANCH-ERASED-RZ-DEGREE-OR-BOUNDS-REFUSAL, BRANCH-ERASED-RZ-COLLABORATOR-FAILURE, BRANCH-ERASED-RZ-SUCCESS, BRANCH-PLANT-BEZOUT-PARAM-OR-BOUNDS-REFUSAL, BRANCH-PLANT-BEZOUT-SPECTRAL-BUDGET-EXHAUSTED, BRANCH-PLANT-BEZOUT-COLLABORATOR-FAILURE, BRANCH-PLANT-BEZOUT-SUCCESS, BRANCH-VERIFY-HINT-MISMATCH, BRANCH-VERIFY-HINT-VALID
/// Contract: generate_erased_rz_hint_columns and plant_bezout_hint_columns enforce bounds, trial exhaustion, and collaborator errors, produce exact kernel hints, and verify_hint_kernel_relation detects mismatches.
/// Arrange: default parity_matrix, mismatched m2 degree, over-wide R_Z dist, out-of-range Bezout weights/trials, impossible unity spectral ratio 1/1 (max_trials=3), faulty engine, and tampered hint bundle.
/// Act: invoke generate_erased_rz_hint_columns, plant_bezout_hint_columns, and verify_hint_kernel_relation across all cases.
/// Assert: invalid/exhausted/faulty inputs return exact Mp12TrapdoorError variants, valid hints verify across all nu rows, and tampered or descriptor-mismatched hints fail verification.
#[test]
fn hint_generation_and_verification_cover_erased_rz_and_planted_bezout_contracts() {
    // Arrange
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let faulty_engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        FaultyGaussianCapability {
            inner: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
            fail_vectors: true,
            fail_coset_scalars: false,
        },
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let desc =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default());
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let parity_matrix = engine
        .gen_trap(
            build_gen_trap_params(GenTrapParamsOverrides {
                descriptor: Some(desc.clone()),
                distribution: Some(Mp12TrapdoorDistribution::CenteredBinomialEta2),
            }),
            build_gen_trap_payload(
                &seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
        )
        .expect("gen_trap succeeds")
        .parity_matrix;
    let mut m2_coeffs = vec![0_i64; desc.degree().degree()];
    m2_coeffs[0] = DEFAULT_M2_CONST_COEFF;
    m2_coeffs[1] = DEFAULT_M2_X_COEFF;
    let m2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(desc.degree()),
        coefficients: Some(m2_coeffs),
    });
    let wrong_deg_m2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let over_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1_000),
        denominator: Some(1),
    });
    let unity_ratio = build_spectral_ratio_bound(SpectralRatioBoundConstructorParamsOverrides {
        numerator: Some(1),
        denominator: Some(1),
    });
    let wide_ratio = build_spectral_ratio_bound(SpectralRatioBoundConstructorParamsOverrides {
        numerator: Some(100_000),
        denominator: Some(1),
    });
    let default_rz_params = build_generate_erased_rz_hint_columns_params(
        GenerateErasedRzHintColumnsParamsOverrides::default(),
    );
    let default_rz_payload = build_generate_erased_rz_hint_columns_payload(
        &parity_matrix,
        &m2,
        &seed,
        DEFAULT_MP12_DOMAIN_TAG,
        DEFAULT_MP12_TRANSCRIPT_CONTEXT,
        GenerateErasedRzHintColumnsPayloadOverrides,
    );
    let default_bz_payload = build_plant_bezout_hint_columns_payload(
        &parity_matrix,
        &seed,
        DEFAULT_MP12_DOMAIN_TAG,
        DEFAULT_MP12_TRANSCRIPT_CONTEXT,
        PlantBezoutHintColumnsPayloadOverrides,
    );
    let verify_hint_params =
        build_verify_hint_kernel_relation_params(VerifyHintKernelRelationParamsOverrides);

    // Act
    let rz_over_dist = engine.generate_erased_rz_hint_columns(
        build_generate_erased_rz_hint_columns_params(GenerateErasedRzHintColumnsParamsOverrides {
            rz_distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian {
                width: over_width,
            }),
        }),
        default_rz_payload,
    );
    let rz_deg_err = engine.generate_erased_rz_hint_columns(
        default_rz_params,
        build_generate_erased_rz_hint_columns_payload(
            &parity_matrix,
            &wrong_deg_m2,
            &seed,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            GenerateErasedRzHintColumnsPayloadOverrides,
        ),
    );
    let rz_collab_err =
        faulty_engine.generate_erased_rz_hint_columns(default_rz_params, default_rz_payload);
    let rz_ok = engine
        .generate_erased_rz_hint_columns(default_rz_params, default_rz_payload)
        .expect("erased R_Z hint succeeds")
        .hint_bundle;

    let bz_zero_w = engine.plant_bezout_hint_columns(
        build_plant_bezout_hint_columns_params(PlantBezoutHintColumnsParamsOverrides {
            d_tilde_ternary_weight: Some(0),
            fg_ternary_weight: Some(BEZOUT_FG_TERNARY_WEIGHT),
            spectral_ratio_bound: Some(None),
            max_trials: Some(4),
        }),
        default_bz_payload,
    );
    let bz_over_trials = engine.plant_bezout_hint_columns(
        build_plant_bezout_hint_columns_params(PlantBezoutHintColumnsParamsOverrides {
            d_tilde_ternary_weight: Some(BEZOUT_D_TILDE_TERNARY_WEIGHT),
            fg_ternary_weight: Some(BEZOUT_FG_TERNARY_WEIGHT),
            spectral_ratio_bound: Some(None),
            max_trials: Some(MAX_BEZOUT_SPECTRAL_TRIALS + 1),
        }),
        default_bz_payload,
    );
    let bz_exhausted = engine.plant_bezout_hint_columns(
        build_plant_bezout_hint_columns_params(PlantBezoutHintColumnsParamsOverrides {
            d_tilde_ternary_weight: Some(BEZOUT_D_TILDE_TERNARY_WEIGHT),
            fg_ternary_weight: Some(BEZOUT_FG_TERNARY_WEIGHT),
            spectral_ratio_bound: Some(Some(unity_ratio)),
            max_trials: Some(3),
        }),
        default_bz_payload,
    );
    let bz_collab = faulty_engine.plant_bezout_hint_columns(
        build_plant_bezout_hint_columns_params(PlantBezoutHintColumnsParamsOverrides {
            max_trials: Some(4),
            ..Default::default()
        }),
        default_bz_payload,
    );
    let bz_ok = engine
        .plant_bezout_hint_columns(
            build_plant_bezout_hint_columns_params(PlantBezoutHintColumnsParamsOverrides {
                spectral_ratio_bound: Some(Some(wide_ratio)),
                max_trials: Some(8),
                ..Default::default()
            }),
            default_bz_payload,
        )
        .expect("planted bezout succeeds");

    let ver_rz = engine.verify_hint_kernel_relation(
        verify_hint_params,
        build_verify_hint_kernel_relation_payload(
            &parity_matrix,
            Mp12HintBundleRef::ErasedRz(&rz_ok),
            VerifyHintKernelRelationPayloadOverrides,
        ),
    );
    let ver_bz = engine.verify_hint_kernel_relation(
        verify_hint_params,
        build_verify_hint_kernel_relation_payload(
            &parity_matrix,
            Mp12HintBundleRef::PlantedBezout(&bz_ok.hint_bundle),
            VerifyHintKernelRelationPayloadOverrides,
        ),
    );

    let mut tampered_a1 = rz_ok.a1_columns().to_vec();
    tampered_a1[0][1] = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(desc.ring().clone()),
        coefficients: Some(vec![0_u64; 128]),
    });
    let tampered_rz =
        build_mp12_erased_rz_hint_bundle(Mp12ErasedRzHintBundleConstructorParamsOverrides {
            descriptor: Some(desc),
            a1_columns: Some(tampered_a1),
            z_top: Some(rz_ok.z_top().to_vec()),
            m2: Some(rz_ok.m2().clone()),
        });
    let ver_tampered_hint = engine.verify_hint_kernel_relation(
        verify_hint_params,
        build_verify_hint_kernel_relation_payload(
            &parity_matrix,
            Mp12HintBundleRef::ErasedRz(&tampered_rz),
            VerifyHintKernelRelationPayloadOverrides,
        ),
    );
    let other_desc = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(build_prime_ring_descriptor(
            PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET2_P),
            },
        )),
        module_rank: Some(1),
        gadget_base: Some(64),
    });
    let other_hint =
        build_mp12_erased_rz_hint_bundle(Mp12ErasedRzHintBundleConstructorParamsOverrides {
            descriptor: Some(other_desc),
            ..Default::default()
        });
    let ver_desc_hint = engine.verify_hint_kernel_relation(
        verify_hint_params,
        build_verify_hint_kernel_relation_payload(
            &parity_matrix,
            Mp12HintBundleRef::ErasedRz(&other_hint),
            VerifyHintKernelRelationPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        rz_over_dist,
        Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
            max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
            actual_abs_bound: 20_000,
        })
    );
    assert_eq!(
        rz_deg_err,
        Err(Mp12TrapdoorError::LatticeRing(
            LatticeRingError::DegreeMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                actual_degree: CyclotomicDegree::Primary256,
            }
        ))
    );
    assert_eq!(
        rz_collab_err,
        Err(Mp12TrapdoorError::DiscreteGaussian(
            DiscreteGaussianError::EmptyDomainTag
        ))
    );
    assert_eq!(
        bz_zero_w,
        Err(Mp12TrapdoorError::BezoutWeightOutOfBounds {
            min_weight: 1,
            max_weight: 128,
            actual_weight: 0,
        })
    );
    assert_eq!(
        bz_over_trials,
        Err(Mp12TrapdoorError::BezoutTrialBudgetOutOfBounds {
            min_trials: 1,
            max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
            actual_trials: MAX_BEZOUT_SPECTRAL_TRIALS + 1,
        })
    );
    assert_eq!(
        bz_exhausted,
        Err(Mp12TrapdoorError::SpectralFlatnessTrialBudgetExhausted {
            trials_attempted: 3,
        })
    );
    assert_eq!(
        bz_collab,
        Err(Mp12TrapdoorError::DiscreteGaussian(
            DiscreteGaussianError::EmptyDomainTag
        ))
    );
    assert_eq!(
        ver_rz,
        Ok(VerifyHintKernelRelationSuccessReturn { verified_rows: 2 })
    );
    assert_eq!(
        ver_bz,
        Ok(VerifyHintKernelRelationSuccessReturn { verified_rows: 2 })
    );
    assert_eq!(
        ver_tampered_hint,
        Err(Mp12TrapdoorError::HintKernelRelationInvalid { row_index: 1 })
    );
    assert_eq!(
        ver_desc_hint,
        Err(Mp12TrapdoorError::GadgetDescriptorMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: E77_SET2_P,
            expected_rank: 2,
            expected_base: 64,
            actual_degree: CyclotomicDegree::Subring128,
            actual_modulus: E77_SET2_P,
            actual_rank: 1,
            actual_base: 64,
        })
    );
} // hint_generation_and_verification_cover_erased_rz_and_planted_bezout_contracts
