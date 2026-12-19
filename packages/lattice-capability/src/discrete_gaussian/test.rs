//! Unit tests proving closed identifier, rational `GaussianWidth`, and closed-set ordering branches of [`super`],
//! plus shared thread-local `Drop` zeroization observers.

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use super::interface::{
    DIRECT_CDF_MAX_STD_DEV, DiscreteDistributionKind, DiscreteGaussianError, GaussianWidth,
    MAX_GAUSSIAN_STD_DEV, MAX_GAUSSIAN_WIDTH_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
    MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
};
use super::mock::{
    GaussianWidthConstructorParamsOverrides, build_gaussian_width_constructor_params,
};
use super::mock_conformance::DiscreteGaussianConformanceCheck;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_I128_SNAPSHOTS: RefCell<Vec<i128>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_I64_SCALAR_SNAPSHOTS: RefCell<Vec<i64>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_I64_SLICE_SNAPSHOTS: RefCell<Vec<Vec<i64>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_scrubbed_i128(value: i128) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_I128_SNAPSHOTS.with(|cell| cell.borrow_mut().push(value));
}

pub(super) fn observe_scrubbed_i64_scalar(value: i64) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_I64_SCALAR_SNAPSHOTS.with(|cell| cell.borrow_mut().push(value));
}

pub(super) fn observe_scrubbed_i64_slice(values: &[i64]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().push(values.to_vec()));
}

pub(super) fn clear_scrubbed_observations() {
    ARMED.with(|armed| armed.set(true));
    SCRUBBED_I128_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SCALAR_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
}

pub(super) fn take_scrubbed_i128_snapshots() -> Vec<i128> {
    ARMED.with(|armed| armed.set(false));
    SCRUBBED_I128_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub(super) fn take_scrubbed_i64_scalar_snapshots() -> Vec<i64> {
    ARMED.with(|armed| armed.set(false));
    SCRUBBED_I64_SCALAR_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub(super) fn take_scrubbed_i64_slice_snapshots() -> Vec<Vec<i64>> {
    ARMED.with(|armed| armed.set(false));
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-DIST-KIND-METADATA
/// Contract: DiscreteDistributionKind::name and tag map every closed variant to its distinct canonical spelling and nonzero framing tag 1..=5.
/// Arrange: DiscreteDistributionKind::ALL across all 5 closed variants.
/// Act: evaluate name and tag on each variant in DiscreteDistributionKind::ALL.
/// Assert: pairs equal the 5 canonical (spelling, tag) tuples with 5 distinct spellings and strictly ascending tags.
#[test]
fn discrete_distribution_kind_metadata_returns_distinct_canonical_spellings_and_tags() {
    // Arrange
    let variants = DiscreteDistributionKind::ALL;

    // Act
    let pairs: [(&'static str, u8); 5] = [
        (variants[0].name(), variants[0].tag()),
        (variants[1].name(), variants[1].tag()),
        (variants[2].name(), variants[2].tag()),
        (variants[3].name(), variants[3].tag()),
        (variants[4].name(), variants[4].tag()),
    ];

    // Assert
    assert_eq!(
        pairs,
        [
            ("zero_centered_gaussian", 1_u8),
            ("integer_coset_gaussian", 2_u8),
            ("centered_binomial_eta2", 3_u8),
            ("uniform_ternary", 4_u8),
            ("fixed_weight_ternary", 5_u8),
        ]
    );
    let distinct_names: BTreeSet<&'static str> = pairs.iter().map(|p| p.0).collect();
    assert_eq!(distinct_names.len(), 5);
} // discrete_distribution_kind_metadata_returns_distinct_canonical_spellings_and_tags

/// Covers: CR-08, E93, BRANCH-DIST-KIND-NAME-KNOWN, BRANCH-DIST-KIND-NAME-UNKNOWN
/// Contract: DiscreteDistributionKind::try_from_name and TryFrom<&str> admit every canonical spelling and refuse unknown spellings.
/// Arrange: all 5 canonical spellings from DiscreteDistributionKind::ALL plus counterfactual unknown spelling "continuous_gaussian".
/// Act: invoke DiscreteDistributionKind::try_from_name and TryFrom<&str> across known and unknown spellings.
/// Assert: every canonical spelling round-trips to its variant while "continuous_gaussian" returns Err(UnknownDistributionKindName).
#[test]
fn discrete_distribution_kind_try_from_name_admits_known_and_refuses_unknown() {
    // Arrange
    let all = DiscreteDistributionKind::ALL;
    let unknown = "continuous_gaussian";

    // Act
    let round_tripped: Vec<_> = all
        .iter()
        .map(|v| {
            (
                DiscreteDistributionKind::try_from_name(v.name()),
                DiscreteDistributionKind::try_from(v.name()),
            )
        })
        .collect();
    let refused = DiscreteDistributionKind::try_from_name(unknown);

    // Assert
    for (idx, (by_fn, by_trait)) in round_tripped.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_trait, Ok(all[idx]));
    }
    assert_eq!(
        refused,
        Err(DiscreteGaussianError::UnknownDistributionKindName {
            unrecognized_name: String::from("continuous_gaussian"),
        })
    );
} // discrete_distribution_kind_try_from_name_admits_known_and_refuses_unknown

/// Covers: CR-08, E93, E94, BRANCH-WIDTH-DENOMINATOR-OUT-OF-BOUNDS, BRANCH-WIDTH-VALUE-OUT-OF-BOUNDS
/// Contract: GaussianWidth::try_new refuses zero or over-limit denominators and ratios below 1/16 or above 2^45 while admitting boundary extremes.
/// Arrange: denominator 0, denominator MAX + 1, numerator 0, sub-minimum 1/17, over-ceiling (2^45 * 2 + 1)/2, alongside valid boundaries 1/16 and 2^45.
/// Act: invoke GaussianWidth::try_new across all five invalid and two valid boundary parameter sets.
/// Assert: each invalid input returns its exact typed DiscreteGaussianError while 1/16 and 2^45 succeed.
#[test]
fn gaussian_width_try_new_refuses_out_of_bounds_denominators_and_ratios() {
    // Arrange
    let zero_den =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(1),
            denominator: Some(0),
        });
    let over_den =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(1),
            denominator: Some(MAX_GAUSSIAN_WIDTH_DENOMINATOR + 1),
        });
    let zero_num =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(0),
            denominator: Some(1),
        });
    let sub_min =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(1),
            denominator: Some(17),
        });
    let over_max =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some((MAX_GAUSSIAN_STD_DEV << 1) + 1),
            denominator: Some(2),
        });
    let min_ok = build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
        numerator: Some(MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR),
        denominator: Some(MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR),
    });
    let max_ok = build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
        numerator: Some(MAX_GAUSSIAN_STD_DEV),
        denominator: Some(1),
    });

    // Act
    let zero_den_res = GaussianWidth::try_new(zero_den);
    let over_den_res = GaussianWidth::try_new(over_den);
    let zero_num_res = GaussianWidth::try_new(zero_num);
    let sub_min_res = GaussianWidth::try_new(sub_min);
    let over_max_res = GaussianWidth::try_new(over_max);
    let min_ok_res = GaussianWidth::try_new(min_ok);
    let max_ok_res = GaussianWidth::try_new(max_ok);

    // Assert
    assert_eq!(
        zero_den_res,
        Err(DiscreteGaussianError::WidthDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR,
            actual_denominator: 0,
        })
    );
    assert_eq!(
        over_den_res,
        Err(DiscreteGaussianError::WidthDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR,
            actual_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR + 1,
        })
    );
    assert_eq!(
        zero_num_res,
        Err(DiscreteGaussianError::WidthOutOfBounds {
            numerator: 0,
            denominator: 1,
            min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
            min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
            max_std_dev: MAX_GAUSSIAN_STD_DEV,
        })
    );
    assert_eq!(
        sub_min_res,
        Err(DiscreteGaussianError::WidthOutOfBounds {
            numerator: 1,
            denominator: 17,
            min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
            min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
            max_std_dev: MAX_GAUSSIAN_STD_DEV,
        })
    );
    assert_eq!(
        over_max_res,
        Err(DiscreteGaussianError::WidthOutOfBounds {
            numerator: (MAX_GAUSSIAN_STD_DEV << 1) + 1,
            denominator: 2,
            min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
            min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
            max_std_dev: MAX_GAUSSIAN_STD_DEV,
        })
    );
    assert!(min_ok_res.is_ok());
    assert!(max_ok_res.is_ok());
} // gaussian_width_try_new_refuses_out_of_bounds_denominators_and_ratios

/// Covers: CR-08, E93, E94, BRANCH-WIDTH-VALID, BRANCH-WIDTH-REGIME-AND-TAILCUT
/// Contract: GaussianWidth::try_new canonicalizes equal rationals by gcd and evaluates uses_direct_cdf and exact ceiling tailcut_abs_bound.
/// Arrange: unreduced 30/20 vs 3/2, exact direct-CDF threshold 16/2 (= 8), just-above-threshold 8001/1000 (= 8.001), and narrow 1/16.
/// Act: construct all five GaussianWidth instances and query numerator, denominator, uses_direct_cdf, and tailcut_abs_bound.
/// Assert: 30/20 equals 3/2 with (3, 2); 8 uses direct CDF (tailcut 160); 8.001 uses wide rejection (tailcut 161); 1/16 has tailcut 2.
#[test]
fn gaussian_width_try_new_canonicalizes_rationals_and_classifies_regimes_and_tailcuts() {
    // Arrange
    let unreduced =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(30),
            denominator: Some(20),
        });
    let canonical =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(3),
            denominator: Some(2),
        });
    let at_threshold =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(DIRECT_CDF_MAX_STD_DEV * 2),
            denominator: Some(2),
        });
    let above_threshold =
        build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
            numerator: Some(8_001),
            denominator: Some(1_000),
        });
    let narrow = build_gaussian_width_constructor_params(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1),
        denominator: Some(16),
    });

    // Act
    let w_unreduced = GaussianWidth::try_new(unreduced).expect("30/20 valid");
    let w_canonical = GaussianWidth::try_new(canonical).expect("3/2 valid");
    let w_at = GaussianWidth::try_new(at_threshold).expect("16/2 valid");
    let w_above = GaussianWidth::try_new(above_threshold).expect("8001/1000 valid");
    let w_narrow = GaussianWidth::try_new(narrow).expect("1/16 valid");

    // Assert
    assert_eq!(w_unreduced, w_canonical);
    assert_eq!((w_unreduced.numerator(), w_unreduced.denominator()), (3, 2));
    assert!(w_unreduced.uses_direct_cdf());
    assert_eq!(w_unreduced.tailcut_abs_bound(), 30);

    assert_eq!((w_at.numerator(), w_at.denominator()), (8, 1));
    assert!(w_at.uses_direct_cdf());
    assert_eq!(w_at.tailcut_abs_bound(), 160);

    assert!(!w_above.uses_direct_cdf());
    assert_eq!(w_above.tailcut_abs_bound(), 161);

    assert!(w_narrow.uses_direct_cdf());
    assert_eq!(w_narrow.tailcut_abs_bound(), 2);
} // gaussian_width_try_new_canonicalizes_rationals_and_classifies_regimes_and_tailcuts

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-CLOSED-SET-ORDER
/// Contract: DiscreteDistributionKind and DiscreteGaussianConformanceCheck derive total Ord matching their ALL slices and ascending tags.
/// Arrange: ALL slices of DiscreteDistributionKind and DiscreteGaussianConformanceCheck.
/// Act: collect reversed ALL slices into BTreeSet and DiscreteGaussianConformanceCheck::name spellings into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1], DiscreteDistributionKind::tag ascends strictly, BTreeSet reproduces ALL, and all 7 check spellings are distinct.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    // Arrange
    let dist_all = DiscreteDistributionKind::ALL;
    let conf_all = DiscreteGaussianConformanceCheck::ALL;

    // Act
    let dist_set: BTreeSet<_> = dist_all.iter().rev().copied().collect();
    let conf_set: BTreeSet<_> = conf_all.iter().rev().copied().collect();
    let conf_names: BTreeSet<&'static str> = conf_all.iter().map(|c| c.name()).collect();

    // Assert
    assert!(dist_all.windows(2).all(|w| w[0] < w[1]));
    assert!(dist_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(
        dist_set.into_iter().collect::<Vec<_>>(),
        dist_all.as_slice()
    );
    assert!(conf_all.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        conf_set.into_iter().collect::<Vec<_>>(),
        conf_all.as_slice()
    );
    assert_eq!(conf_names.len(), 7);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
