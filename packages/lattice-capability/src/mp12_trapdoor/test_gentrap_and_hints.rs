//! Unit tests proving `Mp12TrapdoorEngine::new`, `expand_a_bar_prime`, `gen_trap`,
//! `generate_erased_rz_hint_columns`, `plant_bezout_hint_columns`, `verify_trapdoor_relation`, and
//! `verify_hint_kernel_relation` branches, including collaborator fault propagation.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
    DiscreteGaussianEngineConstructorParamsOverrides, DiscreteGaussianError,
    GaussianWidthConstructorParamsOverrides, IDiscreteGaussianCapability,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH, SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload,
    SampleCbd2PolynomialReturn, SampleCbd2VectorParams, SampleCbd2VectorPayload,
    SampleCbd2VectorReturn, SampleCosetPolynomialParams, SampleCosetPolynomialPayload,
    SampleCosetPolynomialReturn, SampleCosetScalarParams, SampleCosetScalarPayload,
    SampleCosetScalarReturn, SampleCosetScalarsParams, SampleCosetScalarsPayload,
    SampleCosetScalarsReturn, SampleFixedWeightTernaryPolynomialParams,
    SampleFixedWeightTernaryPolynomialPayload, SampleFixedWeightTernaryPolynomialReturn,
    SampleFixedWeightTernaryVectorParams, SampleFixedWeightTernaryVectorPayload,
    SampleFixedWeightTernaryVectorReturn, SampleGaussianPolynomialParams,
    SampleGaussianPolynomialPayload, SampleGaussianPolynomialReturn, SampleGaussianVectorParams,
    SampleGaussianVectorPayload, SampleGaussianVectorReturn, SampleUniformTernaryPolynomialParams,
    SampleUniformTernaryPolynomialPayload, SampleUniformTernaryPolynomialReturn,
    SampleUniformTernaryVectorParams, SampleUniformTernaryVectorPayload,
    SampleUniformTernaryVectorReturn, build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P, LatticeRingEngine,
    LatticeRingEngineConstructorParams, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
};

use super::interface::{MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12TrapdoorDistribution, Mp12TrapdoorError};
use super::interface_ops::{
    IMp12TrapdoorCapability, Mp12TrapdoorEngine, VerifyTrapdoorRelationSuccessReturn,
};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_SEED_A_BAR, DEFAULT_MP12_TRANSCRIPT_CONTEXT,
    DEFAULT_MP12_TRAPDOOR_TEST_SEED, Mp12GadgetDescriptorConstructorParamsOverrides,
    Mp12PublicParityMatrixConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    build_mp12_gadget_descriptor, build_mp12_public_parity_matrix, build_mp12_trapdoor_engine,
    build_mp12_trapdoor_engine_constructor_params,
};
use super::mock_ops::{
    ExpandABarPrimeParamsOverrides, ExpandABarPrimePayloadOverrides, GenTrapParamsOverrides,
    GenTrapPayloadOverrides, VerifyTrapdoorRelationParamsOverrides,
    VerifyTrapdoorRelationPayloadOverrides, build_expand_a_bar_prime_params,
    build_expand_a_bar_prime_payload, build_gen_trap_params, build_gen_trap_payload,
    build_verify_trapdoor_relation_params, build_verify_trapdoor_relation_payload,
};

#[derive(Clone, Copy)]
pub(super) struct FaultyGaussianCapability {
    pub(super) inner: DiscreteGaussianEngine,
    pub(super) fail_vectors: bool,
    pub(super) fail_coset_scalars: bool,
}

impl IDiscreteGaussianCapability for FaultyGaussianCapability {
    fn sample_gaussian_polynomial(
        &self,
        params: SampleGaussianPolynomialParams,
        payload: SampleGaussianPolynomialPayload<'_>,
    ) -> SampleGaussianPolynomialReturn {
        self.inner.sample_gaussian_polynomial(params, payload)
    }

    fn sample_gaussian_vector(
        &self,
        params: SampleGaussianVectorParams,
        payload: SampleGaussianVectorPayload<'_>,
    ) -> SampleGaussianVectorReturn {
        if self.fail_vectors {
            return Err(DiscreteGaussianError::EmptyDomainTag);
        }
        self.inner.sample_gaussian_vector(params, payload)
    }

    fn sample_coset_scalar(
        &self,
        params: SampleCosetScalarParams,
        payload: SampleCosetScalarPayload<'_>,
    ) -> SampleCosetScalarReturn {
        self.inner.sample_coset_scalar(params, payload)
    }

    fn sample_coset_scalars(
        &self,
        params: SampleCosetScalarsParams,
        payload: SampleCosetScalarsPayload<'_>,
    ) -> SampleCosetScalarsReturn {
        if self.fail_coset_scalars {
            return Err(DiscreteGaussianError::CosetCenterNumeratorMinOverflow);
        }
        self.inner.sample_coset_scalars(params, payload)
    }

    fn sample_coset_polynomial(
        &self,
        params: SampleCosetPolynomialParams,
        payload: SampleCosetPolynomialPayload<'_>,
    ) -> SampleCosetPolynomialReturn {
        self.inner.sample_coset_polynomial(params, payload)
    }

    fn sample_cbd2_polynomial(
        &self,
        params: SampleCbd2PolynomialParams,
        payload: SampleCbd2PolynomialPayload<'_>,
    ) -> SampleCbd2PolynomialReturn {
        self.inner.sample_cbd2_polynomial(params, payload)
    }

    fn sample_cbd2_vector(
        &self,
        params: SampleCbd2VectorParams,
        payload: SampleCbd2VectorPayload<'_>,
    ) -> SampleCbd2VectorReturn {
        if self.fail_vectors {
            return Err(DiscreteGaussianError::EmptyDomainTag);
        }
        self.inner.sample_cbd2_vector(params, payload)
    }

    fn sample_uniform_ternary_polynomial(
        &self,
        params: SampleUniformTernaryPolynomialParams,
        payload: SampleUniformTernaryPolynomialPayload<'_>,
    ) -> SampleUniformTernaryPolynomialReturn {
        self.inner
            .sample_uniform_ternary_polynomial(params, payload)
    }

    fn sample_uniform_ternary_vector(
        &self,
        params: SampleUniformTernaryVectorParams,
        payload: SampleUniformTernaryVectorPayload<'_>,
    ) -> SampleUniformTernaryVectorReturn {
        if self.fail_vectors {
            return Err(DiscreteGaussianError::EmptyDomainTag);
        }
        self.inner.sample_uniform_ternary_vector(params, payload)
    }

    fn sample_fixed_weight_ternary_polynomial(
        &self,
        params: SampleFixedWeightTernaryPolynomialParams,
        payload: SampleFixedWeightTernaryPolynomialPayload<'_>,
    ) -> SampleFixedWeightTernaryPolynomialReturn {
        self.inner
            .sample_fixed_weight_ternary_polynomial(params, payload)
    }

    fn sample_fixed_weight_ternary_vector(
        &self,
        params: SampleFixedWeightTernaryVectorParams,
        payload: SampleFixedWeightTernaryVectorPayload<'_>,
    ) -> SampleFixedWeightTernaryVectorReturn {
        if self.fail_vectors {
            return Err(DiscreteGaussianError::EmptyDomainTag);
        }
        self.inner
            .sample_fixed_weight_ternary_vector(params, payload)
    }
}

/// Covers: CR-08@v2, E93, E94, BRANCH-ENGINE-NEW, BRANCH-EXPAND-ABAR-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-EXPAND-ABAR-SUCCESS
/// Contract: Mp12TrapdoorEngine::new constructs deterministic capability and expand_a_bar_prime enforces 65_536-byte context limit and SHAKE256 determinism.
/// Arrange: default descriptor, 65_537-byte oversized context, valid context, and alternate context.
/// Act: construct Mp12TrapdoorEngine and invoke expand_a_bar_prime across oversized, repeated valid, and alternate contexts.
/// Assert: oversized context returns TranscriptContextExceedsMaximum, repeated valid calls match bit-for-bit, and alternate context differs.
#[test]
fn engine_new_and_expand_a_bar_prime_enforce_context_bounds_and_determinism() {
    // Arrange
    let engine = Mp12TrapdoorEngine::new(build_mp12_trapdoor_engine_constructor_params(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    ));
    let expand_params = build_expand_a_bar_prime_params(ExpandABarPrimeParamsOverrides {
        descriptor: Some(build_mp12_gadget_descriptor(
            Mp12GadgetDescriptorConstructorParamsOverrides::default(),
        )),
    });
    let over_ctx = vec![0x11_u8; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let over_res = engine.expand_a_bar_prime(
        expand_params.clone(),
        build_expand_a_bar_prime_payload(
            &DEFAULT_MP12_SEED_A_BAR,
            &over_ctx,
            ExpandABarPrimePayloadOverrides,
        ),
    );
    let first = engine
        .expand_a_bar_prime(
            expand_params.clone(),
            build_expand_a_bar_prime_payload(
                &DEFAULT_MP12_SEED_A_BAR,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                ExpandABarPrimePayloadOverrides,
            ),
        )
        .expect("valid expand_a_bar_prime");
    let second = engine
        .expand_a_bar_prime(
            expand_params.clone(),
            build_expand_a_bar_prime_payload(
                &DEFAULT_MP12_SEED_A_BAR,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                ExpandABarPrimePayloadOverrides,
            ),
        )
        .expect("replayed expand_a_bar_prime");
    let alt = engine
        .expand_a_bar_prime(
            expand_params,
            build_expand_a_bar_prime_payload(
                &DEFAULT_MP12_SEED_A_BAR,
                b"alternate-context",
                ExpandABarPrimePayloadOverrides,
            ),
        )
        .expect("alt expand_a_bar_prime");

    // Assert
    assert_eq!(
        over_res,
        Err(Mp12TrapdoorError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(first, second);
    assert_ne!(first, alt);
} // engine_new_and_expand_a_bar_prime_enforce_context_bounds_and_determinism

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-GENTRAP-INPUT-BOUNDS-REFUSAL, BRANCH-GENTRAP-COLLABORATOR-FAILURE, BRANCH-GENTRAP-SUCCESS, BRANCH-VERIFY-TRAPDOOR-MISMATCH, BRANCH-VERIFY-TRAPDOOR-VALID
/// Contract: gen_trap enforces distribution/framing bounds and collaborator errors, emits HNF A_0 * [R_0; I_w] == G (mod p), and verify_trapdoor_relation detects any mismatch.
/// Arrange: over-wide distribution, short/long seed, empty/long domain tag, oversized context, faulty sampler, plus valid FiveModEight and IncompleteNttNative descriptors and corrupted A_0 matrices.
/// Act: invoke gen_trap and verify_trapdoor_relation across all invalid, faulty, and valid inputs.
/// Assert: every invalid input or corrupted matrix returns its exact Mp12TrapdoorError while valid FiveModEight and IncompleteNttNative trapdoors pass verification.
#[test]
fn gen_trap_and_verify_trapdoor_relation_enforce_bounds_faults_and_hnf_identity() {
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
    let ntt_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let ntt_desc = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(ntt_ring),
        module_rank: Some(2),
        gadget_base: Some(609),
    });
    let valid_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
    });
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x55_u8; 16]),
    });
    let long_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH + 1,
        }),
        secret_bytes: Some(vec![0x66_u8; MAX_SAMPLER_SEED_BYTE_LENGTH + 1]),
    });
    let over_tag = vec![b't'; MAX_DOMAIN_TAG_BYTE_LENGTH + 1];
    let over_ctx = vec![b'c'; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];
    let over_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1_000),
        denominator: Some(1),
    });
    let tern_params = build_gen_trap_params(GenTrapParamsOverrides {
        descriptor: Some(desc.clone()),
        distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
    });
    let verify_params =
        build_verify_trapdoor_relation_params(VerifyTrapdoorRelationParamsOverrides);

    let invalid_gen_cases = [
        (
            build_gen_trap_params(GenTrapParamsOverrides {
                descriptor: Some(desc.clone()),
                distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian {
                    width: over_width,
                }),
            }),
            build_gen_trap_payload(
                &valid_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound: 20_000,
            },
        ),
        (
            tern_params.clone(),
            build_gen_trap_payload(
                &short_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::SeedByteLengthOutOfBounds {
                min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                actual_byte_length: 16,
            },
        ),
        (
            tern_params.clone(),
            build_gen_trap_payload(
                &long_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::SeedByteLengthOutOfBounds {
                min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                actual_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH + 1,
            },
        ),
        (
            tern_params.clone(),
            build_gen_trap_payload(
                &valid_seed,
                b"",
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::EmptyDomainTag,
        ),
        (
            tern_params.clone(),
            build_gen_trap_payload(
                &valid_seed,
                &over_tag,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::DomainTagExceedsMaximum {
                max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
                actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH + 1,
            },
        ),
        (
            tern_params.clone(),
            build_gen_trap_payload(
                &valid_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                &over_ctx,
                GenTrapPayloadOverrides,
            ),
            Mp12TrapdoorError::TranscriptContextExceedsMaximum {
                max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
                actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1,
            },
        ),
    ];

    // Act
    let invalid_gen_outcomes: Vec<_> = invalid_gen_cases
        .into_iter()
        .map(|(p, pl, expected)| (engine.gen_trap(p, pl), expected))
        .collect();
    let res_collab = faulty_engine.gen_trap(
        tern_params,
        build_gen_trap_payload(
            &valid_seed,
            DEFAULT_MP12_DOMAIN_TAG,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            GenTrapPayloadOverrides,
        ),
    );
    let gen_five = engine
        .gen_trap(
            build_gen_trap_params(GenTrapParamsOverrides {
                descriptor: Some(desc.clone()),
                distribution: Some(Mp12TrapdoorDistribution::CenteredBinomialEta2),
            }),
            build_gen_trap_payload(
                &valid_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
        )
        .expect("FiveModEight gen_trap succeeds");
    let gen_ntt = engine
        .gen_trap(
            build_gen_trap_params(GenTrapParamsOverrides {
                descriptor: Some(ntt_desc),
                distribution: Some(Mp12TrapdoorDistribution::UniformTernary),
            }),
            build_gen_trap_payload(
                &valid_seed,
                DEFAULT_MP12_DOMAIN_TAG,
                DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                GenTrapPayloadOverrides,
            ),
        )
        .expect("IncompleteNttNative gen_trap succeeds");

    let ver_five = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &gen_five.parity_matrix,
            &gen_five.trapdoor,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );
    let ver_ntt = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &gen_ntt.parity_matrix,
            &gen_ntt.trapdoor,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );
    let ver_desc_mismatch = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &gen_five.parity_matrix,
            &gen_ntt.trapdoor,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );
    let wrong_seed_matrix =
        build_mp12_public_parity_matrix(Mp12PublicParityMatrixConstructorParamsOverrides {
            descriptor: Some(desc.clone()),
            seed_a_bar: Some(DEFAULT_MP12_SEED_A_BAR),
            a_bar_prime_rows: Some(gen_five.parity_matrix.a_bar_prime_rows().to_vec()),
            a_gadget_rows: Some(gen_five.parity_matrix.a_gadget_rows().to_vec()),
        });
    let ver_seed_mismatch = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &wrong_seed_matrix,
            &gen_five.trapdoor,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );
    let ver_wrong_ctx = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &gen_five.parity_matrix,
            &gen_five.trapdoor,
            b"wrong-ctx",
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );
    let mut tampered_gad_rows = gen_five.parity_matrix.a_gadget_rows().to_vec();
    tampered_gad_rows[1][2] = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(desc.ring().clone()),
        coefficients: Some(vec![0_u64; 128]),
    });
    let tampered_matrix =
        build_mp12_public_parity_matrix(Mp12PublicParityMatrixConstructorParamsOverrides {
            descriptor: Some(desc),
            seed_a_bar: Some(*gen_five.parity_matrix.seed_a_bar()),
            a_bar_prime_rows: Some(gen_five.parity_matrix.a_bar_prime_rows().to_vec()),
            a_gadget_rows: Some(tampered_gad_rows),
        });
    let ver_tampered = engine.verify_trapdoor_relation(
        verify_params,
        build_verify_trapdoor_relation_payload(
            &tampered_matrix,
            &gen_five.trapdoor,
            DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            VerifyTrapdoorRelationPayloadOverrides,
        ),
    );

    // Assert
    for (outcome, expected_err) in invalid_gen_outcomes {
        assert_eq!(outcome, Err(expected_err));
    }
    assert_eq!(
        res_collab,
        Err(Mp12TrapdoorError::DiscreteGaussian(
            DiscreteGaussianError::EmptyDomainTag
        ))
    );
    assert_eq!(
        ver_five,
        Ok(VerifyTrapdoorRelationSuccessReturn {
            verified_columns: 4
        })
    );
    assert_eq!(
        ver_ntt,
        Ok(VerifyTrapdoorRelationSuccessReturn {
            verified_columns: 8
        })
    );
    assert_eq!(
        ver_desc_mismatch,
        Err(Mp12TrapdoorError::GadgetDescriptorMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: E77_SET2_P,
            expected_rank: 2,
            expected_base: 64,
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: CT_MLWE_CAT3_NTT_P,
            actual_rank: 2,
            actual_base: 609,
        })
    );
    assert_eq!(ver_seed_mismatch, Err(Mp12TrapdoorError::SeedABarMismatch));
    assert_eq!(
        ver_wrong_ctx,
        Err(Mp12TrapdoorError::TrapdoorRelationInvalid {
            row_index: 0,
            col_index: 0,
        })
    );
    assert_eq!(
        ver_tampered,
        Err(Mp12TrapdoorError::TrapdoorRelationInvalid {
            row_index: 1,
            col_index: 2,
        })
    );
} // gen_trap_and_verify_trapdoor_relation_enforce_bounds_faults_and_hnf_identity
