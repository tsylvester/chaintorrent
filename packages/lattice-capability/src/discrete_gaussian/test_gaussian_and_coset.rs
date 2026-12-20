//! Unit tests proving `DiscreteGaussianEngine` zero-centered discrete Gaussian polynomial and vector branches
//! across direct-CDF and wide-rejection regimes.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::ntt_ring::{CyclotomicDegree, MAX_MODULE_DIMENSION};

use super::interface::{
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, DiscreteGaussianError,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_GAUSSIAN_STD_DEV, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use super::interface_ops::{DiscreteGaussianEngine, IDiscreteGaussianCapability};
use super::mock::{
    DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, DEFAULT_SAMPLER_DOMAIN_TAG,
    DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT, DiscreteGaussianEngineConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, build_discrete_gaussian_engine,
    build_discrete_gaussian_engine_constructor_params, build_gaussian_width,
};
use super::mock_ops::{
    SampleGaussianPolynomialParamsOverrides, SampleGaussianPolynomialPayloadOverrides,
    SampleGaussianVectorParamsOverrides, SampleGaussianVectorPayloadOverrides,
    build_sample_gaussian_polynomial_params, build_sample_gaussian_polynomial_payload,
    build_sample_gaussian_vector_params, build_sample_gaussian_vector_payload,
};

/// Covers: CR-07@v2, CR-08, E93, BRANCH-ENGINE-NEW, BRANCH-GAUSSIAN-POLY-SEED-LENGTH-OUT-OF-BOUNDS, BRANCH-GAUSSIAN-POLY-EMPTY-DOMAIN-TAG, BRANCH-GAUSSIAN-POLY-DOMAIN-TAG-EXCEEDS-MAXIMUM, BRANCH-GAUSSIAN-POLY-CONTEXT-EXCEEDS-MAXIMUM
/// Contract: DiscreteGaussianEngine::new constructs the engine and sample_gaussian_polynomial enforces seed, domain_tag, and transcript_context bounds in order.
/// Arrange: 31-byte under-min seed, 1025-byte over-max seed, valid 32-byte seed, empty domain tag, 257-byte domain tag, and 65537-byte transcript context.
/// Act: construct DiscreteGaussianEngine via new and invoke sample_gaussian_polynomial across each invalid framing input and a valid counterfactual baseline.
/// Assert: each invalid framing input returns its exact typed DiscreteGaussianError while the valid baseline returns Ok.
#[test]
fn sample_gaussian_polynomial_validates_seed_domain_tag_and_context_bounds() {
    // Arrange
    let engine = DiscreteGaussianEngine::new(build_discrete_gaussian_engine_constructor_params(
        DiscreteGaussianEngineConstructorParamsOverrides,
    ));
    let params =
        build_sample_gaussian_polynomial_params(SampleGaussianPolynomialParamsOverrides::default());
    let short_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH - 1,
        }),
        secret_bytes: Some(vec![0x11_u8; MIN_SAMPLER_SEED_BYTE_LENGTH - 1]),
    });
    let long_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH + 1,
        }),
        secret_bytes: Some(vec![0x22_u8; MAX_SAMPLER_SEED_BYTE_LENGTH + 1]),
    });
    let valid_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let oversized_tag = vec![b'd'; MAX_DOMAIN_TAG_BYTE_LENGTH + 1];
    let oversized_ctx = vec![b'x'; MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let short_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &short_seed,
            b"",
            &oversized_ctx,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );
    let long_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &long_seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );
    let empty_tag_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &valid_seed,
            b"",
            &oversized_ctx,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );
    let long_tag_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &valid_seed,
            &oversized_tag,
            &oversized_ctx,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );
    let long_ctx_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &valid_seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            &oversized_ctx,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );
    let valid_res = engine.sample_gaussian_polynomial(
        params,
        build_sample_gaussian_polynomial_payload(
            &valid_seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleGaussianPolynomialPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        short_res,
        Err(DiscreteGaussianError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH - 1,
        })
    );
    assert_eq!(
        long_res,
        Err(DiscreteGaussianError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(empty_tag_res, Err(DiscreteGaussianError::EmptyDomainTag));
    assert_eq!(
        long_tag_res,
        Err(DiscreteGaussianError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH + 1,
        })
    );
    assert_eq!(
        long_ctx_res,
        Err(DiscreteGaussianError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH + 1,
        })
    );
    assert!(valid_res.is_ok());
} // sample_gaussian_polynomial_validates_seed_domain_tag_and_context_bounds

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-GAUSSIAN-POLY-DIRECT-CDF-SUCCESS, BRANCH-GAUSSIAN-POLY-WIDE-REJECTION-SUCCESS
/// Contract: sample_gaussian_polynomial samples deterministic tailcut-bounded polynomials across direct-CDF (σ <= 8) and wide-rejection (8 < σ <= 2^45) regimes.
/// Arrange: direct-CDF width 9/6 (= 3/2) and wide-rejection widths 9/1 and 2^45 across Primary256 and Subring128.
/// Act: sample polynomials under unreduced 9/6 vs canonical 3/2 and under wide widths 9/1 and 2^45.
/// Assert: equal-rational widths produce identical polynomials, direct and wide polynomials differ, and all coefficients obey tailcut bounds with non-trivial spread.
#[test]
fn sample_gaussian_polynomial_executes_direct_cdf_and_wide_rejection_regimes() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let w_direct_a = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(3),
        denominator: Some(2),
    });
    let w_direct_b = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(9),
        denominator: Some(6),
    });
    let w_wide_sale = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_SALE_STD_NUMERATOR),
        denominator: Some(C12_SALE_STD_DENOMINATOR),
    });
    let w_wide_max = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(MAX_GAUSSIAN_STD_DEV),
        denominator: Some(1),
    });
    let payload = build_sample_gaussian_polynomial_payload(
        &seed,
        DEFAULT_SAMPLER_DOMAIN_TAG,
        DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
        SampleGaussianPolynomialPayloadOverrides,
    );

    // Act
    let direct_a = engine
        .sample_gaussian_polynomial(
            build_sample_gaussian_polynomial_params(SampleGaussianPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                width: Some(w_direct_a),
                stream_counter: Some(7),
            }),
            payload,
        )
        .expect("direct 3/2 succeeds")
        .polynomial;
    let direct_b = engine
        .sample_gaussian_polynomial(
            build_sample_gaussian_polynomial_params(SampleGaussianPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                width: Some(w_direct_b),
                stream_counter: Some(7),
            }),
            payload,
        )
        .expect("direct 9/6 succeeds")
        .polynomial;
    let wide_sale = engine
        .sample_gaussian_polynomial(
            build_sample_gaussian_polynomial_params(SampleGaussianPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                width: Some(w_wide_sale),
                stream_counter: Some(7),
            }),
            payload,
        )
        .expect("wide 9/1 succeeds")
        .polynomial;
    let wide_max = engine
        .sample_gaussian_polynomial(
            build_sample_gaussian_polynomial_params(SampleGaussianPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                width: Some(w_wide_max),
                stream_counter: Some(7),
            }),
            payload,
        )
        .expect("wide 2^45 succeeds")
        .polynomial;

    // Assert
    assert_eq!(direct_a, direct_b);
    assert_ne!(direct_a, wide_sale);
    assert!(
        direct_a
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= w_direct_a.tailcut_abs_bound())
    );
    assert!(direct_a.coefficients().iter().any(|&c| c > 0));
    assert!(direct_a.coefficients().iter().any(|&c| c < 0));
    assert!(
        wide_sale
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= w_wide_sale.tailcut_abs_bound())
    );
    assert!(
        wide_sale
            .coefficients()
            .iter()
            .any(|c| c.unsigned_abs() > 3)
    );
    assert!(
        wide_max
            .coefficients()
            .iter()
            .all(|c| c.unsigned_abs() <= w_wide_max.tailcut_abs_bound())
    );
    assert!(
        wide_max
            .coefficients()
            .iter()
            .any(|c| c.unsigned_abs() > (1_u64 << 40))
    );
} // sample_gaussian_polynomial_executes_direct_cdf_and_wide_rejection_regimes

/// Covers: CR-07@v2, CR-08, E93, BRANCH-GAUSSIAN-VECTOR-DIMENSION-OUT-OF-BOUNDS, BRANCH-GAUSSIAN-VECTOR-DELEGATION-FAILURE, BRANCH-GAUSSIAN-VECTOR-SUCCESS
/// Contract: sample_gaussian_vector enforces 1..=MAX_MODULE_DIMENSION ahead of framing checks, surfaces framing errors unchanged, and samples distinct vector polynomials.
/// Arrange: polynomial_count 0 and MAX + 1 with empty domain tag, valid polynomial_count 3 with empty domain tag, and valid polynomial_count 3 with valid framing.
/// Act: invoke sample_gaussian_vector across all four configurations.
/// Assert: dimension 0 and MAX + 1 return ModuleDimensionOutOfBounds, invalid framing returns EmptyDomainTag, and valid call emits 3 distinct polynomials.
#[test]
fn sample_gaussian_vector_validates_dimension_surfaces_delegation_errors_and_samples_distinct_elements()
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
    let zero_dim = engine.sample_gaussian_vector(
        build_sample_gaussian_vector_params(SampleGaussianVectorParamsOverrides {
            polynomial_count: Some(0),
            ..Default::default()
        }),
        build_sample_gaussian_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleGaussianVectorPayloadOverrides,
        ),
    );
    let over_dim = engine.sample_gaussian_vector(
        build_sample_gaussian_vector_params(SampleGaussianVectorParamsOverrides {
            polynomial_count: Some(MAX_MODULE_DIMENSION + 1),
            ..Default::default()
        }),
        build_sample_gaussian_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleGaussianVectorPayloadOverrides,
        ),
    );
    let delegated_err = engine.sample_gaussian_vector(
        build_sample_gaussian_vector_params(SampleGaussianVectorParamsOverrides {
            polynomial_count: Some(3),
            ..Default::default()
        }),
        build_sample_gaussian_vector_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            SampleGaussianVectorPayloadOverrides,
        ),
    );
    let ok_vec = engine
        .sample_gaussian_vector(
            build_sample_gaussian_vector_params(SampleGaussianVectorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                polynomial_count: Some(3),
                stream_counter: Some(u64::MAX),
                ..Default::default()
            }),
            build_sample_gaussian_vector_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                SampleGaussianVectorPayloadOverrides,
            ),
        )
        .expect("3-polynomial vector succeeds")
        .polynomials;

    // Assert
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
    assert_eq!(delegated_err, Err(DiscreteGaussianError::EmptyDomainTag));
    assert_eq!(ok_vec.len(), 3);
    assert_ne!(ok_vec[0], ok_vec[1]);
    assert_ne!(ok_vec[1], ok_vec[2]);
    assert_ne!(ok_vec[0], ok_vec[2]);
} // sample_gaussian_vector_validates_dimension_surfaces_delegation_errors_and_samples_distinct_elements

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-GAUSSIAN-VECTOR-SUCCESS, BRANCH-GAUSSIAN-POLY-WIDE-REJECTION-SUCCESS
/// Contract: sample_gaussian_vector samples Cat5-scale 4608-coefficient (18 x 256) wide-Gaussian batches deterministically within tailcut bounds and debug cost budgets.
/// Arrange: wide Gaussian width σ_a = 296_147 over CyclotomicDegree::Primary256 with polynomial_count = 18 (4608 coefficients).
/// Act: invoke sample_gaussian_vector twice with identical framing to verify deterministic replay across all 18 polynomials.
/// Assert: both 18-polynomial batches match bit-for-bit, adjacent polynomials differ, and all 4608 coefficients lie within 20*σ_a tailcut bounds.
#[test]
fn sample_gaussian_vector_cat5_wide_rejection_batch_is_deterministic_and_bounded() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let wide_sigma_a = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(296_147),
        denominator: Some(1),
    });
    let params = build_sample_gaussian_vector_params(SampleGaussianVectorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        width: Some(wide_sigma_a),
        polynomial_count: Some(18),
        stream_counter: Some(42),
    });
    let payload = build_sample_gaussian_vector_payload(
        &seed,
        DEFAULT_SAMPLER_DOMAIN_TAG,
        DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
        SampleGaussianVectorPayloadOverrides,
    );

    // Act
    let batch_a = engine
        .sample_gaussian_vector(params, payload)
        .expect("Cat5 18x256 wide Gaussian batch succeeds")
        .polynomials;
    let batch_b = engine
        .sample_gaussian_vector(params, payload)
        .expect("Cat5 18x256 replay succeeds")
        .polynomials;

    // Assert
    assert_eq!(batch_a.len(), 18);
    assert_eq!(batch_a, batch_b);
    let tailcut = wide_sigma_a.tailcut_abs_bound();
    assert!(batch_a.windows(2).all(|w| w[0] != w[1]));
    assert!(
        batch_a
            .iter()
            .flat_map(|p| p.coefficients().iter())
            .all(|c| c.unsigned_abs() <= tailcut)
    );
} // sample_gaussian_vector_cat5_wide_rejection_batch_is_deterministic_and_bounded
