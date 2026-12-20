//! Unit tests proving pure-integer `sample_g` smoothing-width, syndrome, framing, collaborator-fault, and
//! base-`b` preimage reconstruction branches across small, `36`-bit (`D_{j + 1} > 2^{62}`), and non-power-of-two bases.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
    DiscreteGaussianEngineConstructorParamsOverrides, DiscreteGaussianError,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P, LatticeRingEngine,
    LatticeRingEngineConstructorParams, LatticeRingError,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SeededRingPolynomialParams, build_prime_ring_descriptor, build_ring_polynomial,
    build_seeded_ring_polynomial,
};

use super::interface::Mp12TrapdoorError;
use super::interface_ops::IMp12TrapdoorCapability;
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    build_mp12_gadget_descriptor, build_mp12_trapdoor_engine,
};
use super::mock_conformance_laws::eval_gadget_times_signed_vec;
use super::mock_ops::{
    SampleGParamsOverrides, SampleGPayloadOverrides, build_sample_g_params, build_sample_g_payload,
};
use super::test_gentrap_and_hints::FaultyGaussianCapability;

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-SAMPLE-G-WIDTH-BELOW-SMOOTHING-BOUND, BRANCH-SAMPLE-G-SYNDROME-OR-BOUNDS-REFUSAL, BRANCH-SAMPLE-G-COLLABORATOR-FAILURE, BRANCH-SAMPLE-G-SUCCESS
/// Contract: sample_g enforces sigma_G^2 >= b^2 + 1, syndrome/framing bounds, and collaborator fault propagation, and solves G * z == u (mod p) across small, 36-bit (D_{j+1} > 2^62), and non-power-of-two bases.
/// Arrange: sub-smoothing width, short syndrome, wrong-ring syndrome, empty domain tag, faulty coset-scalar engine, plus valid descriptors (b=64 on 3253, b=4 on 36-bit CT_MLWE_CAT3_NTT_P where D_{j+1} > 2^62, and b=609).
/// Act: invoke sample_g across all invalid and valid parameter sets.
/// Assert: each invalid input or collaborator fault returns its exact Mp12TrapdoorError, and every valid SampleG output reconstructs u modulo p.
#[test]
fn sample_g_enforces_smoothing_syndrome_bounds_and_reconstructs_across_all_regimes() {
    // Arrange
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let engine = build_mp12_trapdoor_engine(
        ring_engine,
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let desc_64 =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default());
    let width_64_ok = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(65),
        denominator: Some(1),
    });
    let width_64_low = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(64),
        denominator: Some(1),
    });
    let syn_64 = vec![
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_64.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 0,
        }),
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_64.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 1,
        }),
    ];
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let wrong_ring_syn = vec![
        syn_64[0].clone(),
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(other_ring),
            coefficients: None,
        }),
    ];
    let faulty_engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        FaultyGaussianCapability {
            inner: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
            fail_vectors: false,
            fail_coset_scalars: true,
        },
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );

    let ring_36bit = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let desc_large_denom =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(ring_36bit.clone()),
            module_rank: Some(1),
            gadget_base: Some(4),
        });
    let syn_large_denom = vec![build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: desc_large_denom.ring().clone(),
        seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
        sample_index: 2,
    })];
    let desc_609 = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(ring_36bit),
        module_rank: Some(2),
        gadget_base: Some(609),
    });
    let syn_609 = vec![
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_609.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 3,
        }),
        build_seeded_ring_polynomial(SeededRingPolynomialParams {
            ring: desc_609.ring().clone(),
            seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
            sample_index: 4,
        }),
    ];

    let refusal_cases: [(
        crate::discrete_gaussian::GaussianWidth,
        &[crate::ntt_ring::RingPolynomial],
        &[u8],
        Mp12TrapdoorError,
    ); 4] = [
        (
            width_64_low,
            &syn_64,
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
                gadget_base: 64,
                width_numerator: 64,
                width_denominator: 1,
            },
        ),
        (
            width_64_ok,
            &syn_64[..1],
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::SyndromeLengthMismatch {
                expected_rows: 2,
                actual_rows: 1,
            },
        ),
        (
            width_64_ok,
            &wrong_ring_syn,
            DEFAULT_MP12_DOMAIN_TAG,
            Mp12TrapdoorError::LatticeRing(LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Subring128,
                expected_modulus: E77_SET2_P,
                actual_degree: CyclotomicDegree::Subring128,
                actual_modulus: C12_CAT3_STAT_P,
            }),
        ),
        (width_64_ok, &syn_64, b"", Mp12TrapdoorError::EmptyDomainTag),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .iter()
        .map(|(w, syn, tag, _)| {
            engine.sample_g(
                build_sample_g_params(SampleGParamsOverrides {
                    descriptor: Some(desc_64.clone()),
                    gadget_width: Some(*w),
                }),
                build_sample_g_payload(
                    syn,
                    &seed,
                    tag,
                    DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                    SampleGPayloadOverrides,
                ),
            )
        })
        .collect();
    let res_collab = faulty_engine.sample_g(
        build_sample_g_params(SampleGParamsOverrides {
            descriptor: Some(desc_64.clone()),
            gadget_width: Some(width_64_ok),
        }),
        build_sample_g_payload(
            &syn_64,
            &seed,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            SampleGPayloadOverrides,
        ),
    );
    let valid_regimes = [
        (desc_64, width_64_ok, syn_64.as_slice()),
        (
            desc_large_denom,
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(5),
                denominator: Some(1),
            }),
            syn_large_denom.as_slice(),
        ),
        (
            desc_609,
            build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(610),
                denominator: Some(1),
            }),
            syn_609.as_slice(),
        ),
    ];
    let valid_preimages: Vec<_> = valid_regimes
        .iter()
        .map(|(desc, width, syn)| {
            engine
                .sample_g(
                    build_sample_g_params(SampleGParamsOverrides {
                        descriptor: Some(desc.clone()),
                        gadget_width: Some(*width),
                    }),
                    build_sample_g_payload(
                        syn,
                        &seed,
                        DEFAULT_MP12_DOMAIN_TAG,
                        DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                        SampleGPayloadOverrides,
                    ),
                )
                .expect("valid sample_g regime succeeds")
                .gadget_preimage
        })
        .collect();

    // Assert
    for (outcome, (_, _, _, expected_err)) in refusal_outcomes.into_iter().zip(refusal_cases) {
        assert_eq!(outcome, Err(expected_err));
    }
    assert_eq!(
        res_collab,
        Err(Mp12TrapdoorError::DiscreteGaussian(
            DiscreteGaussianError::CosetCenterNumeratorMinOverflow
        ))
    );
    for (preimage, (desc, _, expected_syn)) in valid_preimages.iter().zip(valid_regimes.iter()) {
        assert_eq!(
            eval_gadget_times_signed_vec(&ring_engine, desc, preimage).as_deref(),
            Some(*expected_syn)
        );
    }
} // sample_g_enforces_smoothing_syndrome_bounds_and_reconstructs_across_all_regimes
