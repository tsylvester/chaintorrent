//! Unit tests proving `RationalCosetCenter`, `CosetScalarSample`, and `CosetScalarSamples` admission, refusal,
//! diagnostic redaction, `Drop` zeroization, constant-time equality, and `DiscreteGaussianError` formatting.

#![allow(clippy::expect_used)]

use std::error::Error;

use subtle::ConstantTimeEq;

use crate::ntt_ring::{CyclotomicDegree, LatticeRingError};

use super::interface::{
    CosetScalarSample, CosetScalarSamples, DiscreteGaussianError, MAX_BATCH_SCALAR_COUNT,
    MAX_COSET_CENTER_DENOMINATOR, MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_GAUSSIAN_STD_DEV,
    MAX_GAUSSIAN_WIDTH_DENOMINATOR, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
    MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR, MIN_SAMPLER_SEED_BYTE_LENGTH, RationalCosetCenter,
};
use super::mock::{
    CosetScalarSampleConstructorParamsOverrides, CosetScalarSamplesConstructorParamsOverrides,
    RationalCosetCenterConstructorParamsOverrides, build_coset_scalar_sample,
    build_coset_scalar_sample_constructor_params, build_coset_scalar_samples,
    build_coset_scalar_samples_constructor_params, build_rational_coset_center,
    build_rational_coset_center_constructor_params,
};
use super::test::{
    clear_scrubbed_observations, take_scrubbed_i64_scalar_snapshots,
    take_scrubbed_i64_slice_snapshots, take_scrubbed_i128_snapshots,
};

/// Covers: CR-07@v2, CR-08, E94, BRANCH-COSET-CENTER-DENOMINATOR-OUT-OF-BOUNDS, BRANCH-COSET-CENTER-NUMERATOR-MIN-OVERFLOW, BRANCH-COSET-CENTER-VALID
/// Contract: RationalCosetCenter::try_new refuses zero/over-limit denominators and i128::MIN numerator without leaking secrets and admits valid bounds.
/// Arrange: denominator 0, denominator MAX + 1, numerator i128::MIN, and valid boundary extremes -i128::MAX and +i128::MAX over MAX_COSET_CENTER_DENOMINATOR.
/// Act: invoke RationalCosetCenter::try_new on all five parameter sets.
/// Assert: invalid cases return exact secret-free DiscreteGaussianError variants while boundary extremes return Ok preserving numerator and denominator.
#[test]
fn rational_coset_center_try_new_validates_denominator_and_excludes_i128_min() {
    // Arrange
    let zero_den = build_rational_coset_center_constructor_params(
        RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-987_654),
            denominator: Some(0),
        },
    );
    let over_den = build_rational_coset_center_constructor_params(
        RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(987_654),
            denominator: Some(MAX_COSET_CENTER_DENOMINATOR + 1),
        },
    );
    let min_num = build_rational_coset_center_constructor_params(
        RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(i128::MIN),
            denominator: Some(2),
        },
    );
    let neg_max = build_rational_coset_center_constructor_params(
        RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-i128::MAX),
            denominator: Some(MAX_COSET_CENTER_DENOMINATOR),
        },
    );
    let pos_max = build_rational_coset_center_constructor_params(
        RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(i128::MAX),
            denominator: Some(1),
        },
    );

    // Act
    let zero_res = RationalCosetCenter::try_new(zero_den);
    let over_res = RationalCosetCenter::try_new(over_den);
    let min_res = RationalCosetCenter::try_new(min_num);
    let neg_ok = RationalCosetCenter::try_new(neg_max).expect("-i128::MAX valid");
    let pos_ok = RationalCosetCenter::try_new(pos_max).expect("+i128::MAX valid");

    // Assert
    assert_eq!(
        zero_res,
        Err(DiscreteGaussianError::CosetCenterDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_COSET_CENTER_DENOMINATOR,
            actual_denominator: 0,
        })
    );
    assert_eq!(
        over_res,
        Err(DiscreteGaussianError::CosetCenterDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_COSET_CENTER_DENOMINATOR,
            actual_denominator: MAX_COSET_CENTER_DENOMINATOR + 1,
        })
    );
    assert_eq!(
        min_res,
        Err(DiscreteGaussianError::CosetCenterNumeratorMinOverflow)
    );
    assert_eq!(
        (neg_ok.numerator(), neg_ok.denominator()),
        (-i128::MAX, MAX_COSET_CENTER_DENOMINATOR)
    );
    assert_eq!((pos_ok.numerator(), pos_ok.denominator()), (i128::MAX, 1));
} // rational_coset_center_try_new_validates_denominator_and_excludes_i128_min

/// Covers: CR-07@v2, E94, BRANCH-SCALAR-SAMPLE-MIN-OVERFLOW, BRANCH-SCALAR-SAMPLE-VALID, BRANCH-SCALAR-BATCH-COUNT-OUT-OF-BOUNDS, BRANCH-SCALAR-BATCH-LOWEST-INDEX-MIN-OVERFLOW, BRANCH-SCALAR-BATCH-VALID
/// Contract: CosetScalarSample::try_new and CosetScalarSamples::try_new enforce non-empty bounded counts and record the lowest i64::MIN index.
/// Arrange: i64::MIN scalar, valid -i64::MAX scalar, empty batch, MAX + 1 batch, batch with i64::MIN at indices 2 and 4, and valid batch.
/// Act: invoke CosetScalarSample::try_new and CosetScalarSamples::try_new across all six inputs.
/// Assert: i64::MIN scalar fails at index 0, count violations return ScalarBatchCountOutOfBounds, batch min-overflow reports lowest index 2, and valid inputs succeed.
#[test]
fn coset_scalar_sample_and_batch_constructors_validate_counts_and_lowest_i64_min_index() {
    // Arrange
    let min_scalar =
        build_coset_scalar_sample_constructor_params(CosetScalarSampleConstructorParamsOverrides {
            value: Some(i64::MIN),
        });
    let valid_scalar =
        build_coset_scalar_sample_constructor_params(CosetScalarSampleConstructorParamsOverrides {
            value: Some(-i64::MAX),
        });
    let empty_batch = build_coset_scalar_samples_constructor_params(
        CosetScalarSamplesConstructorParamsOverrides {
            samples: Some(Vec::new()),
        },
    );
    let over_batch = build_coset_scalar_samples_constructor_params(
        CosetScalarSamplesConstructorParamsOverrides {
            samples: Some(vec![0_i64; MAX_BATCH_SCALAR_COUNT + 1]),
        },
    );
    let two_mins_batch = build_coset_scalar_samples_constructor_params(
        CosetScalarSamplesConstructorParamsOverrides {
            samples: Some(vec![10_i64, -20_i64, i64::MIN, 30_i64, i64::MIN]),
        },
    );
    let valid_batch = build_coset_scalar_samples_constructor_params(
        CosetScalarSamplesConstructorParamsOverrides {
            samples: Some(vec![-i64::MAX, 0_i64, i64::MAX]),
        },
    );

    // Act
    let min_scalar_res = CosetScalarSample::try_new(min_scalar);
    let valid_scalar_ok = CosetScalarSample::try_new(valid_scalar).expect("-i64::MAX valid");
    let empty_res = CosetScalarSamples::try_new(empty_batch);
    let over_res = CosetScalarSamples::try_new(over_batch);
    let two_mins_res = CosetScalarSamples::try_new(two_mins_batch);
    let valid_batch_ok = CosetScalarSamples::try_new(valid_batch).expect("3-element batch valid");

    // Assert
    assert_eq!(
        min_scalar_res,
        Err(DiscreteGaussianError::ScalarSampleMinOverflow { index: 0 })
    );
    assert_eq!(valid_scalar_ok.value(), -i64::MAX);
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
    assert_eq!(
        two_mins_res,
        Err(DiscreteGaussianError::ScalarSampleMinOverflow { index: 2 })
    );
    assert_eq!(valid_batch_ok.samples(), &[-i64::MAX, 0_i64, i64::MAX]);
    assert_eq!(valid_batch_ok.len(), 3);
    assert!(!valid_batch_ok.is_empty());
} // coset_scalar_sample_and_batch_constructors_validate_counts_and_lowest_i64_min_index

/// Covers: CR-07@v2, E94, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2
/// Contract: RationalCosetCenter, CosetScalarSample, and CosetScalarSamples redact secrets in Debug/Display, scrub buffers on Drop (retaining snapshots only while ARMED inside clear_*..take_* and retaining zero snapshots when disarmed), and compare via ConstantTimeEq.
/// Arrange: secret center -424_242/7, secret scalar -313_131, and secret batch [-515_151, 616_161] alongside matching/differing peers and unarmed values dropped before arming and after take_*.
/// Act: drop unarmed values before arming, format Debug/Display, evaluate ct_eq/eq across matching and counterfactual differing values, arm via clear_scrubbed_observations, drop the primary containers, take snapshots to disarm, and drop clones while disarmed.
/// Assert: unarmed drops before arming and after take_* retain zero snapshots, formatted outputs omit all secret digits, ct_eq/eq discriminate equal vs unequal values, and armed Drop snapshots are all zero.
#[test]
fn secret_containers_redact_diagnostics_zeroize_on_drop_and_compare_in_constant_time() {
    // Arrange
    let unarmed_center =
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-111_222),
            denominator: Some(3),
        });
    let unarmed_scalar = build_coset_scalar_sample(CosetScalarSampleConstructorParamsOverrides {
        value: Some(-222_333),
    });
    let unarmed_batch = build_coset_scalar_samples(CosetScalarSamplesConstructorParamsOverrides {
        samples: Some(vec![-333_444, 444_555]),
    });

    let center = build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
        numerator: Some(-424_242),
        denominator: Some(7),
    });
    let center_same = center.clone();
    let center_diff_num =
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(424_242),
            denominator: Some(7),
        });
    let center_diff_den =
        build_rational_coset_center(RationalCosetCenterConstructorParamsOverrides {
            numerator: Some(-424_242),
            denominator: Some(9),
        });

    let scalar = build_coset_scalar_sample(CosetScalarSampleConstructorParamsOverrides {
        value: Some(-313_131),
    });
    let scalar_same = scalar.clone();
    let scalar_diff = build_coset_scalar_sample(CosetScalarSampleConstructorParamsOverrides {
        value: Some(313_131),
    });

    let batch = build_coset_scalar_samples(CosetScalarSamplesConstructorParamsOverrides {
        samples: Some(vec![-515_151, 616_161]),
    });
    let batch_same = batch.clone();
    let batch_diff_val = build_coset_scalar_samples(CosetScalarSamplesConstructorParamsOverrides {
        samples: Some(vec![-515_151, 616_162]),
    });
    let batch_diff_len = build_coset_scalar_samples(CosetScalarSamplesConstructorParamsOverrides {
        samples: Some(vec![-515_151]),
    });

    // Act
    drop(unarmed_center);
    drop(unarmed_scalar);
    drop(unarmed_batch);
    let unarmed_before_i128 = take_scrubbed_i128_snapshots();
    let unarmed_before_i64_scalar = take_scrubbed_i64_scalar_snapshots();
    let unarmed_before_i64_slices = take_scrubbed_i64_slice_snapshots();

    let diagnostics =
        format!("{center:?} | {center} | {scalar:?} | {scalar} | {batch:?} | {batch}");
    let eq_checks = (
        bool::from(center.ct_eq(&center_same)) && center == center_same,
        !bool::from(center.ct_eq(&center_diff_num)) && center != center_diff_num,
        !bool::from(center.ct_eq(&center_diff_den)) && center != center_diff_den,
        bool::from(scalar.ct_eq(&scalar_same)) && scalar == scalar_same,
        !bool::from(scalar.ct_eq(&scalar_diff)) && scalar != scalar_diff,
        bool::from(batch.ct_eq(&batch_same)) && batch == batch_same,
        !bool::from(batch.ct_eq(&batch_diff_val)) && batch != batch_diff_val,
        !bool::from(batch.ct_eq(&batch_diff_len)) && batch != batch_diff_len,
    );
    let (scrubbed_i128, scrubbed_i64_scalar, scrubbed_i64_slices) = {
        let _guard = clear_scrubbed_observations();
        drop(center);
        drop(scalar);
        drop(batch);
        (
            take_scrubbed_i128_snapshots(),
            take_scrubbed_i64_scalar_snapshots(),
            take_scrubbed_i64_slice_snapshots(),
        )
    };

    drop(center_same);
    drop(scalar_same);
    drop(batch_same);
    let disarmed_after_i128 = take_scrubbed_i128_snapshots();
    let disarmed_after_i64_scalar = take_scrubbed_i64_scalar_snapshots();
    let disarmed_after_i64_slices = take_scrubbed_i64_slice_snapshots();

    // Assert
    assert!(unarmed_before_i128.is_empty());
    assert!(unarmed_before_i64_scalar.is_empty());
    assert!(unarmed_before_i64_slices.is_empty());
    assert!(diagnostics.contains('7') && diagnostics.contains('2'));
    assert!(!diagnostics.contains("424242"));
    assert!(!diagnostics.contains("313131"));
    assert!(!diagnostics.contains("515151"));
    assert!(!diagnostics.contains("616161"));
    assert_eq!(eq_checks, (true, true, true, true, true, true, true, true));
    assert_eq!(scrubbed_i128, vec![0_i128]);
    assert_eq!(scrubbed_i64_scalar, vec![0_i64]);
    assert_eq!(scrubbed_i64_slices, vec![vec![0_i64, 0_i64]]);
    assert!(disarmed_after_i128.is_empty());
    assert!(disarmed_after_i64_scalar.is_empty());
    assert!(disarmed_after_i64_slices.is_empty());
} // secret_containers_redact_diagnostics_zeroize_on_drop_and_compare_in_constant_time

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: every DiscreteGaussianError variant formats a non-empty secret-free Display diagnostic and delegates LatticeRing source intact.
/// Arrange: all 16 DiscreteGaussianError variants including LatticeRing(SignedCoefficientMinOverflow { index: 9 }).
/// Act: format each variant via Display and inspect std::error::Error::source across non-delegating and LatticeRing variants.
/// Assert: every formatted message is non-empty and secret-free, non-delegating variants have source() == None, and LatticeRing downcasts intact.
#[test]
fn discrete_gaussian_error_display_is_secret_free_and_preserves_lattice_ring_source() {
    // Arrange
    let inner_ring_err = LatticeRingError::SignedCoefficientMinOverflow { index: 9 };
    let variants = [
        DiscreteGaussianError::UnknownDistributionKindName {
            unrecognized_name: String::from("bad_dist"),
        },
        DiscreteGaussianError::WidthDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR,
            actual_denominator: 0,
        },
        DiscreteGaussianError::WidthOutOfBounds {
            numerator: 1,
            denominator: 32,
            min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
            min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
            max_std_dev: MAX_GAUSSIAN_STD_DEV,
        },
        DiscreteGaussianError::CosetCenterDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_COSET_CENTER_DENOMINATOR,
            actual_denominator: 0,
        },
        DiscreteGaussianError::CosetCenterNumeratorMinOverflow,
        DiscreteGaussianError::ScalarBatchCountOutOfBounds {
            min_count: 1,
            max_count: MAX_BATCH_SCALAR_COUNT,
            actual_count: 0,
        },
        DiscreteGaussianError::ScalarSampleMinOverflow { index: 3 },
        DiscreteGaussianError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: 16,
        },
        DiscreteGaussianError::EmptyDomainTag,
        DiscreteGaussianError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: 300,
        },
        DiscreteGaussianError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: 70_000,
        },
        DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: 256,
            actual_dimension: 0,
        },
        DiscreteGaussianError::TernaryWeightExceedsDegree {
            degree: CyclotomicDegree::Subring128,
            max_weight: 128,
            actual_weight: 129,
        },
        DiscreteGaussianError::CosetCenterCountMismatch {
            expected_count: 256,
            actual_count: 128,
        },
        DiscreteGaussianError::CosetSampleOverflow { index: 5 },
        DiscreteGaussianError::LatticeRing(inner_ring_err.clone()),
    ];

    // Act
    let messages: Vec<String> = variants.iter().map(ToString::to_string).collect();

    // Assert
    for (idx, err) in variants.iter().enumerate() {
        assert!(!messages[idx].is_empty());
        if let DiscreteGaussianError::LatticeRing(expected) = err {
            assert_eq!(messages[idx], expected.to_string());
            let recovered = err
                .source()
                .and_then(|src| src.downcast_ref::<LatticeRingError>());
            assert_eq!(recovered, Some(&inner_ring_err));
        } else {
            assert!(err.source().is_none());
        }
    }
} // discrete_gaussian_error_display_is_secret_free_and_preserves_lattice_ring_source
