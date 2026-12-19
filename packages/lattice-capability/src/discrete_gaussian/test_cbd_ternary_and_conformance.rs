//! Unit tests proving `CBD_2`, uniform ternary, and fixed-weight ternary branches of [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::ntt_ring::{CyclotomicDegree, MAX_MODULE_DIMENSION};

use super::interface::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, CBD2_ABS_BOUND, DiscreteGaussianError,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH, TERNARY_ABS_BOUND,
};
use super::interface_ops::IDiscreteGaussianCapability;
use super::mock::{
    DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, DEFAULT_SAMPLER_DOMAIN_TAG,
    DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT, DiscreteGaussianEngineConstructorParamsOverrides,
    build_discrete_gaussian_engine,
};
use super::mock_ternary::{
    SampleCbd2PolynomialParamsOverrides, SampleCbd2PolynomialPayloadOverrides,
    SampleCbd2VectorParamsOverrides, SampleCbd2VectorPayloadOverrides,
    SampleFixedWeightTernaryPolynomialParamsOverrides,
    SampleFixedWeightTernaryPolynomialPayloadOverrides,
    SampleFixedWeightTernaryVectorParamsOverrides, SampleFixedWeightTernaryVectorPayloadOverrides,
    SampleUniformTernaryPolynomialParamsOverrides, SampleUniformTernaryPolynomialPayloadOverrides,
    SampleUniformTernaryVectorParamsOverrides, SampleUniformTernaryVectorPayloadOverrides,
    build_sample_cbd2_polynomial_params, build_sample_cbd2_polynomial_payload,
    build_sample_cbd2_vector_params, build_sample_cbd2_vector_payload,
    build_sample_fixed_weight_ternary_polynomial_params,
    build_sample_fixed_weight_ternary_polynomial_payload,
    build_sample_fixed_weight_ternary_vector_params,
    build_sample_fixed_weight_ternary_vector_payload,
    build_sample_uniform_ternary_polynomial_params,
    build_sample_uniform_ternary_polynomial_payload, build_sample_uniform_ternary_vector_params,
    build_sample_uniform_ternary_vector_payload,
};

/// Covers: CR-07@v2, CR-08, E93, BRANCH-CBD2-POLY-INPUT-BOUNDS-REFUSAL, BRANCH-CBD2-POLY-SUCCESS, BRANCH-CBD2-VECTOR-DIMENSION-OUT-OF-BOUNDS, BRANCH-CBD2-VECTOR-DELEGATION-FAILURE, BRANCH-CBD2-VECTOR-SUCCESS
/// Contract: sample_cbd2_polynomial and sample_cbd2_vector enforce dimension and framing bounds and sample deterministic [-2, 2] polynomials hitting full CBD_2 support.
/// Arrange: valid 32-byte seed, 16-byte under-min seed, 257-byte domain tag, polynomial_count 0 and MAX+1, and valid Primary256 vector of 2 polynomials.
/// Act: invoke sample_cbd2_polynomial and sample_cbd2_vector across all refusal and valid configurations.
/// Assert: each invalid input returns its exact error, valid polynomial covers {-2, -1, 0, 1, 2} within [-2, 2], and vector emits 2 distinct polynomials.
#[test]
fn sample_cbd2_polynomial_and_vector_validate_bounds_and_sample_centered_binomial_eta2() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x33_u8; 16]),
    });
    let oversized_tag = vec![b't'; MAX_DOMAIN_TAG_BYTE_LENGTH + 1];

    // Act
    let short_res = engine.sample_cbd2_polynomial(
        build_sample_cbd2_polynomial_params(SampleCbd2PolynomialParamsOverrides::default()),
        build_sample_cbd2_polynomial_payload(
            &short_seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleCbd2PolynomialPayloadOverrides,
        ),
    );
    let poly_ok = engine
        .sample_cbd2_polynomial(
            build_sample_cbd2_polynomial_params(SampleCbd2PolynomialParamsOverrides::default()),
            build_sample_cbd2_polynomial_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleCbd2PolynomialPayloadOverrides,
            ),
        )
        .expect("CBD_2 polynomial succeeds")
        .polynomial;
    let zero_dim = engine.sample_cbd2_vector(
        build_sample_cbd2_vector_params(SampleCbd2VectorParamsOverrides {
            polynomial_count: Some(0),
            ..Default::default()
        }),
        build_sample_cbd2_vector_payload(
            &seed,
            &oversized_tag,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleCbd2VectorPayloadOverrides,
        ),
    );
    let over_dim = engine.sample_cbd2_vector(
        build_sample_cbd2_vector_params(SampleCbd2VectorParamsOverrides {
            polynomial_count: Some(MAX_MODULE_DIMENSION + 1),
            ..Default::default()
        }),
        build_sample_cbd2_vector_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleCbd2VectorPayloadOverrides,
        ),
    );
    let vec_delegated = engine.sample_cbd2_vector(
        build_sample_cbd2_vector_params(SampleCbd2VectorParamsOverrides::default()),
        build_sample_cbd2_vector_payload(
            &seed,
            &oversized_tag,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleCbd2VectorPayloadOverrides,
        ),
    );
    let vec_ok = engine
        .sample_cbd2_vector(
            build_sample_cbd2_vector_params(SampleCbd2VectorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                polynomial_count: Some(2),
                stream_counter: Some(5),
            }),
            build_sample_cbd2_vector_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleCbd2VectorPayloadOverrides,
            ),
        )
        .expect("CBD_2 vector succeeds")
        .polynomials;

    // Assert
    assert_eq!(
        short_res,
        Err(DiscreteGaussianError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: 16,
        })
    );
    assert!(
        poly_ok
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= CBD2_ABS_BOUND)
    );
    for expected_val in [-2_i64, -1, 0, 1, 2] {
        assert!(poly_ok.coefficients().contains(&expected_val));
    }
    assert_eq!(
        zero_dim,
        Err(DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        over_dim,
        Err(DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        vec_delegated,
        Err(DiscreteGaussianError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(vec_ok.len(), 2);
    assert_ne!(vec_ok[0], vec_ok[1]);
} // sample_cbd2_polynomial_and_vector_validate_bounds_and_sample_centered_binomial_eta2

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-UNIFORM-TERNARY-POLY-INPUT-BOUNDS-REFUSAL, BRANCH-UNIFORM-TERNARY-POLY-SUCCESS, BRANCH-UNIFORM-TERNARY-VECTOR-DIMENSION-OUT-OF-BOUNDS, BRANCH-UNIFORM-TERNARY-VECTOR-DELEGATION-FAILURE, BRANCH-UNIFORM-TERNARY-VECTOR-SUCCESS
/// Contract: sample_uniform_ternary_polynomial and sample_uniform_ternary_vector enforce dimension and framing bounds and sample {-1, 0, 1} polynomials.
/// Arrange: valid 32-byte seed, oversized 65537-byte context, empty domain tag, polynomial_count 0, and valid Subring128 vector of 2 polynomials.
/// Act: invoke sample_uniform_ternary_polynomial and sample_uniform_ternary_vector across refusal and valid inputs.
/// Assert: refusals return exact errors, valid polynomial covers {-1, 0, 1} within TERNARY_ABS_BOUND, and vector emits 2 distinct polynomials.
#[test]
fn sample_uniform_ternary_polynomial_and_vector_validate_bounds_and_sample_balanced_trits() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let oversized_ctx = vec![b'c'; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let ctx_err = engine.sample_uniform_ternary_polynomial(
        build_sample_uniform_ternary_polynomial_params(
            SampleUniformTernaryPolynomialParamsOverrides::default(),
        ),
        build_sample_uniform_ternary_polynomial_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            &oversized_ctx,
            SampleUniformTernaryPolynomialPayloadOverrides,
        ),
    );
    let poly_ok = engine
        .sample_uniform_ternary_polynomial(
            build_sample_uniform_ternary_polynomial_params(
                SampleUniformTernaryPolynomialParamsOverrides::default(),
            ),
            build_sample_uniform_ternary_polynomial_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleUniformTernaryPolynomialPayloadOverrides,
            ),
        )
        .expect("uniform ternary polynomial succeeds")
        .polynomial;
    let dim_err = engine.sample_uniform_ternary_vector(
        build_sample_uniform_ternary_vector_params(SampleUniformTernaryVectorParamsOverrides {
            polynomial_count: Some(0),
            ..Default::default()
        }),
        build_sample_uniform_ternary_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleUniformTernaryVectorPayloadOverrides,
        ),
    );
    let delegated_err = engine.sample_uniform_ternary_vector(
        build_sample_uniform_ternary_vector_params(
            SampleUniformTernaryVectorParamsOverrides::default(),
        ),
        build_sample_uniform_ternary_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleUniformTernaryVectorPayloadOverrides,
        ),
    );
    let vec_ok = engine
        .sample_uniform_ternary_vector(
            build_sample_uniform_ternary_vector_params(SampleUniformTernaryVectorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                polynomial_count: Some(2),
                stream_counter: Some(4),
            }),
            build_sample_uniform_ternary_vector_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleUniformTernaryVectorPayloadOverrides,
            ),
        )
        .expect("uniform ternary vector succeeds")
        .polynomials;

    // Assert
    assert_eq!(
        ctx_err,
        Err(DiscreteGaussianError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1,
        })
    );
    assert!(
        poly_ok
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= TERNARY_ABS_BOUND)
    );
    for trit in [-1_i64, 0, 1] {
        assert!(poly_ok.coefficients().contains(&trit));
    }
    assert_eq!(
        dim_err,
        Err(DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(delegated_err, Err(DiscreteGaussianError::EmptyDomainTag));
    assert_eq!(vec_ok.len(), 2);
    assert_ne!(vec_ok[0], vec_ok[1]);
} // sample_uniform_ternary_polynomial_and_vector_validate_bounds_and_sample_balanced_trits

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-FIXED-WEIGHT-TERNARY-WEIGHT-EXCEEDS-DEGREE, BRANCH-FIXED-WEIGHT-TERNARY-POLY-INPUT-BOUNDS-REFUSAL, BRANCH-FIXED-WEIGHT-TERNARY-POLY-SUCCESS, BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-DIMENSION-OUT-OF-BOUNDS, BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-DELEGATION-FAILURE, BRANCH-FIXED-WEIGHT-TERNARY-VECTOR-SUCCESS
/// Contract: fixed-weight ternary polynomial and vector methods enforce dimension ahead of weight ahead of framing and produce exact L1 weight w in {-1, 0, 1}.
/// Arrange: Subring128 with weight 129 (> 128), empty domain tag, dimension 0 with weight 129, and E94 weights 8 and 32 on Primary256.
/// Act: invoke sample_fixed_weight_ternary_polynomial and sample_fixed_weight_ternary_vector across refusal and valid E94 inputs.
/// Assert: precedence checks fire in exact order, weight-8 polynomial has L1 == 8 within TERNARY_ABS_BOUND dispersed past index 7, and weight-32 vector emits 2 distinct ternary L1 == 32 polynomials.
#[test]
fn sample_fixed_weight_ternary_polynomial_and_vector_enforce_weight_precedence_and_exact_hamming_weight()
 {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });

    // Act
    let weight_err = engine.sample_fixed_weight_ternary_polynomial(
        build_sample_fixed_weight_ternary_polynomial_params(
            SampleFixedWeightTernaryPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                ternary_weight: Some(129),
                stream_counter: Some(0),
            },
        ),
        build_sample_fixed_weight_ternary_polynomial_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleFixedWeightTernaryPolynomialPayloadOverrides,
        ),
    );
    let framing_err = engine.sample_fixed_weight_ternary_polynomial(
        build_sample_fixed_weight_ternary_polynomial_params(
            SampleFixedWeightTernaryPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                ternary_weight: Some(BEZOUT_D_TILDE_TERNARY_WEIGHT),
                stream_counter: Some(0),
            },
        ),
        build_sample_fixed_weight_ternary_polynomial_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleFixedWeightTernaryPolynomialPayloadOverrides,
        ),
    );
    let poly_w8 = engine
        .sample_fixed_weight_ternary_polynomial(
            build_sample_fixed_weight_ternary_polynomial_params(
                SampleFixedWeightTernaryPolynomialParamsOverrides {
                    degree: Some(CyclotomicDegree::Primary256),
                    ternary_weight: Some(BEZOUT_D_TILDE_TERNARY_WEIGHT),
                    stream_counter: Some(2),
                },
            ),
            build_sample_fixed_weight_ternary_polynomial_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleFixedWeightTernaryPolynomialPayloadOverrides,
            ),
        )
        .expect("weight-8 ternary succeeds")
        .polynomial;

    let vec_dim_err = engine.sample_fixed_weight_ternary_vector(
        build_sample_fixed_weight_ternary_vector_params(
            SampleFixedWeightTernaryVectorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                ternary_weight: Some(129),
                polynomial_count: Some(0),
                stream_counter: Some(0),
            },
        ),
        build_sample_fixed_weight_ternary_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleFixedWeightTernaryVectorPayloadOverrides,
        ),
    );
    let vec_weight_delegated = engine.sample_fixed_weight_ternary_vector(
        build_sample_fixed_weight_ternary_vector_params(
            SampleFixedWeightTernaryVectorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                ternary_weight: Some(129),
                polynomial_count: Some(2),
                stream_counter: Some(0),
            },
        ),
        build_sample_fixed_weight_ternary_vector_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleFixedWeightTernaryVectorPayloadOverrides,
        ),
    );
    let vec_w32 = engine
        .sample_fixed_weight_ternary_vector(
            build_sample_fixed_weight_ternary_vector_params(
                SampleFixedWeightTernaryVectorParamsOverrides {
                    degree: Some(CyclotomicDegree::Primary256),
                    ternary_weight: Some(BEZOUT_FG_TERNARY_WEIGHT),
                    polynomial_count: Some(2),
                    stream_counter: Some(3),
                },
            ),
            build_sample_fixed_weight_ternary_vector_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleFixedWeightTernaryVectorPayloadOverrides,
            ),
        )
        .expect("weight-32 ternary vector succeeds")
        .polynomials;

    // Assert
    assert_eq!(
        weight_err,
        Err(DiscreteGaussianError::TernaryWeightExceedsDegree {
            degree: CyclotomicDegree::Subring128,
            max_weight: 128,
            actual_weight: 129,
        })
    );
    assert_eq!(framing_err, Err(DiscreteGaussianError::EmptyDomainTag));
    assert!(
        poly_w8
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= TERNARY_ABS_BOUND)
    );
    let w8_l1: usize = poly_w8.coefficients().iter().filter(|&&c| c != 0).count();
    assert_eq!(w8_l1, BEZOUT_D_TILDE_TERNARY_WEIGHT);
    assert!(poly_w8.coefficients().iter().skip(8).any(|&c| c != 0));

    assert_eq!(
        vec_dim_err,
        Err(DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        vec_weight_delegated,
        Err(DiscreteGaussianError::TernaryWeightExceedsDegree {
            degree: CyclotomicDegree::Subring128,
            max_weight: 128,
            actual_weight: 129,
        })
    );
    assert_eq!(vec_w32.len(), 2);
    assert_ne!(vec_w32[0], vec_w32[1]);
    for p in &vec_w32 {
        assert!(
            p.coefficients()
                .iter()
                .all(|c| c.unsigned_abs() <= TERNARY_ABS_BOUND)
        );
        let count_nz = p.coefficients().iter().filter(|&&c| c != 0).count();
        assert_eq!(count_nz, BEZOUT_FG_TERNARY_WEIGHT);
    }
} // sample_fixed_weight_ternary_polynomial_and_vector_enforce_weight_precedence_and_exact_hamming_weight
