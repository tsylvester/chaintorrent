//! Unit tests proving 1D integer coset scalar, batch, and polynomial branches of [`super`] across direct-CDF and
//! wide-rejection regimes.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::ntt_ring::CyclotomicDegree;

use super::interface::{
    C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR, C12_SALE_STD_DENOMINATOR,
    C12_SALE_STD_NUMERATOR, DiscreteGaussianError, MAX_BATCH_SCALAR_COUNT,
    MAX_COSET_CENTER_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
    MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use super::interface_ops::IDiscreteGaussianCapability;
use super::mock::{
    DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, DEFAULT_SAMPLER_DOMAIN_TAG,
    DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT, DiscreteGaussianEngineConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, RationalCosetCenterConstructorParamsOverrides,
    SeededRationalCosetCentersParamsOverrides, build_discrete_gaussian_engine,
    build_gaussian_width, build_rational_coset_center, build_seeded_rational_coset_centers,
    build_seeded_rational_coset_centers_params,
};
use super::mock_ops::{
    SampleCosetPolynomialParamsOverrides, SampleCosetPolynomialPayloadOverrides,
    SampleCosetScalarParamsOverrides, SampleCosetScalarPayloadOverrides,
    SampleCosetScalarsParamsOverrides, SampleCosetScalarsPayloadOverrides,
    build_sample_coset_polynomial_params, build_sample_coset_polynomial_payload,
    build_sample_coset_scalar_params, build_sample_coset_scalar_payload,
    build_sample_coset_scalars_params, build_sample_coset_scalars_payload,
};

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-COSET-SCALARS-COUNT-OUT-OF-BOUNDS, BRANCH-COSET-SCALARS-INPUT-BOUNDS-REFUSAL, BRANCH-COSET-SCALARS-OVERFLOW, BRANCH-COSET-SCALARS-DIRECT-CDF-SUCCESS, BRANCH-COSET-SCALARS-WIDE-REJECTION-SUCCESS
/// Contract: sample_coset_scalars validates batch count, framing bounds, and lowest-index i64 overflow in constant time and samples exact 1D cosets in both regimes.
/// Arrange: empty and MAX+1 center slices, empty domain tag, overflowing centers at indices 1 (+i128::MAX) and 3 (-i128::MAX), narrow σ=1/16 at f=1/2, direct σ=4.5, and wide σ=9.0.
/// Act: invoke sample_coset_scalars across all refusal and direct-CDF / wide-rejection coset configurations plus +100 integer-shifted centers.
/// Assert: refusals match exact errors (overflow at index 1), narrow σ=1/16 at c=-5/2 yields {-3, -2}, and shifted centers add +100 deterministically.
#[test]
fn sample_coset_scalars_validates_bounds_lowest_overflow_and_samples_both_regimes() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let base_center = build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
        numerator: Some(-5),
        denominator: Some(2),
    });
    let over_batch = vec![base_center.clone(); MAX_BATCH_SCALAR_COUNT + 1];
    let overflow_batch = vec![
        base_center.clone(),
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(i128::MAX),
            denominator: Some(1),
        }),
        base_center.clone(),
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-i128::MAX),
            denominator: Some(1),
        }),
    ];
    let narrow_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR),
        denominator: Some(MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR),
    });
    let reissue_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
        denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
    });
    let wide_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_SALE_STD_NUMERATOR),
        denominator: Some(C12_SALE_STD_DENOMINATOR),
    });
    let max_den_half = (MAX_COSET_CENTER_DENOMINATOR - 1) / 2;
    let mixed_centers = vec![
        base_center,
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-i128::from(max_den_half)),
            denominator: Some(MAX_COSET_CENTER_DENOMINATOR),
        }),
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(7),
            denominator: Some(3),
        }),
    ];
    let shifted_centers: Vec<_> = mixed_centers
        .iter()
        .map(|c| {
            build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
                numerator: Some(c.numerator() + 100_i128 * i128::from(c.denominator())),
                denominator: Some(c.denominator()),
            })
        })
        .collect();

    // Act
    let empty_res = engine.sample_coset_scalars(
        build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides::default()),
        build_sample_coset_scalars_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &[],
            SampleCosetScalarsPayloadOverrides,
        ),
    );
    let over_res = engine.sample_coset_scalars(
        build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides::default()),
        build_sample_coset_scalars_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &over_batch,
            SampleCosetScalarsPayloadOverrides,
        ),
    );
    let framing_res = engine.sample_coset_scalars(
        build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides::default()),
        build_sample_coset_scalars_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &mixed_centers,
            SampleCosetScalarsPayloadOverrides,
        ),
    );
    let overflow_res = engine.sample_coset_scalars(
        build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides::default()),
        build_sample_coset_scalars_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &overflow_batch,
            SampleCosetScalarsPayloadOverrides,
        ),
    );
    let narrow_ok = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                width: Some(narrow_width),
                stream_counter: Some(1),
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &mixed_centers[..1],
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("narrow 1/16 half-integer succeeds")
        .samples;
    let direct_ok = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                width: Some(reissue_width),
                stream_counter: Some(2),
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &mixed_centers,
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("direct coset succeeds")
        .samples;
    let wide_base = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                width: Some(wide_width),
                stream_counter: Some(3),
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &mixed_centers,
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("wide coset base succeeds")
        .samples;
    let wide_shifted = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                width: Some(wide_width),
                stream_counter: Some(3),
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &shifted_centers,
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("wide coset shifted succeeds")
        .samples;

    // Assert
    assert_eq!(
        empty_res,
        Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds {
            min_count: 1,
            max_count: MAX_BATCH_SCALAR_COUNT,
            actual_count: 0,
        })
    );
    assert_eq!(
        over_res,
        Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds {
            min_count: 1,
            max_count: MAX_BATCH_SCALAR_COUNT,
            actual_count: MAX_BATCH_SCALAR_COUNT + 1,
        })
    );
    assert_eq!(framing_res, Err(DiscreteGaussianError::EmptyDomainTag));
    assert_eq!(
        overflow_res,
        Err(DiscreteGaussianError::CosetSampleOverflow { index: 1 })
    );
    assert!(narrow_ok.samples()[0] == -3 || narrow_ok.samples()[0] == -2);
    assert_eq!(direct_ok.len(), 3);
    let expected_shifted: Vec<i64> = wide_base.samples().iter().map(|&v| v + 100).collect();
    assert_eq!(wide_shifted.samples(), expected_shifted.as_slice());
} // sample_coset_scalars_validates_bounds_lowest_overflow_and_samples_both_regimes

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-COSET-SCALAR-DELEGATION-FAILURE, BRANCH-COSET-SCALAR-SUCCESS, BRANCH-COSET-POLY-CENTER-COUNT-MISMATCH, BRANCH-COSET-POLY-DELEGATION-FAILURE, BRANCH-COSET-POLY-SUCCESS
/// Contract: sample_coset_scalar and sample_coset_polynomial enforce center count ahead of framing, propagate delegation errors intact, and match sample_coset_scalars.
/// Arrange: valid Subring128 128-center vector, mismatched 127-center vector, overflowing center, and valid single center.
/// Act: invoke sample_coset_scalar and sample_coset_polynomial across refusal and valid inputs and compare against sample_coset_scalars.
/// Assert: mismatched center count returns CosetCenterCountMismatch ahead of empty tag, delegation errors surface intact, and valid outputs equal sample_coset_scalars.
#[test]
fn sample_coset_scalar_and_polynomial_delegate_and_enforce_degree_center_count() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });
    let centers_128 = build_seeded_rational_coset_centers(
        build_seeded_rational_coset_centers_params(SeededRationalCosetCentersParamsOverrides {
            count: Some(CyclotomicDegree::Subring128.degree()),
            ..Default::default()
        }),
    );
    let overflow_center =
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(i128::from(i64::MAX) + 5_000_000),
            denominator: Some(1),
        });

    // Act
    let scalar_err = engine.sample_coset_scalar(
        build_sample_coset_scalar_params(SampleCosetScalarParamsOverrides::default()),
        build_sample_coset_scalar_payload(
            &seed,
            DEFAULT_SAMPLER_DOMAIN_TAG,
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &overflow_center,
            SampleCosetScalarPayloadOverrides,
        ),
    );
    let scalar_ok = engine
        .sample_coset_scalar(
            build_sample_coset_scalar_params(SampleCosetScalarParamsOverrides {
                stream_counter: Some(9),
                ..Default::default()
            }),
            build_sample_coset_scalar_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &centers_128[0],
                SampleCosetScalarPayloadOverrides,
            ),
        )
        .expect("single coset scalar succeeds")
        .sample;
    let batch_one = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                stream_counter: Some(9),
                ..Default::default()
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                std::slice::from_ref(&centers_128[0]),
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("1-element batch succeeds")
        .samples;

    let count_err = engine.sample_coset_polynomial(
        build_sample_coset_polynomial_params(SampleCosetPolynomialParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            ..Default::default()
        }),
        build_sample_coset_polynomial_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &centers_128[..127],
            SampleCosetPolynomialPayloadOverrides,
        ),
    );
    let poly_delegated_err = engine.sample_coset_polynomial(
        build_sample_coset_polynomial_params(SampleCosetPolynomialParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            ..Default::default()
        }),
        build_sample_coset_polynomial_payload(
            &seed,
            b"",
            DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
            &centers_128,
            SampleCosetPolynomialPayloadOverrides,
        ),
    );
    let poly_ok = engine
        .sample_coset_polynomial(
            build_sample_coset_polynomial_params(SampleCosetPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                stream_counter: Some(11),
                ..Default::default()
            }),
            build_sample_coset_polynomial_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &centers_128,
                SampleCosetPolynomialPayloadOverrides,
            ),
        )
        .expect("128-center coset polynomial succeeds")
        .polynomial;
    let batch_128 = engine
        .sample_coset_scalars(
            build_sample_coset_scalars_params(SampleCosetScalarsParamsOverrides {
                stream_counter: Some(11),
                ..Default::default()
            }),
            build_sample_coset_scalars_payload(
                &seed,
                DEFAULT_SAMPLER_DOMAIN_TAG,
                DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                &centers_128,
                SampleCosetScalarsPayloadOverrides,
            ),
        )
        .expect("128-element coset batch succeeds")
        .samples;

    // Assert
    assert_eq!(
        scalar_err,
        Err(DiscreteGaussianError::CosetSampleOverflow { index: 0 })
    );
    assert_eq!(batch_one.samples(), &[scalar_ok.value()]);
    assert_eq!(
        count_err,
        Err(DiscreteGaussianError::CosetCenterCountMismatch {
            expected_count: 128,
            actual_count: 127,
        })
    );
    assert_eq!(
        poly_delegated_err,
        Err(DiscreteGaussianError::EmptyDomainTag)
    );
    assert_eq!(poly_ok.degree(), CyclotomicDegree::Subring128);
    assert_eq!(poly_ok.coefficients(), batch_128.samples());
} // sample_coset_scalar_and_polynomial_delegate_and_enforce_degree_center_count
