//! Unit tests proving closed identifier, rational `GaussianWidth`, and closed-set ordering branches of [`super`],
//! plus shared thread-local `Drop` zeroization observers.

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use super::fixed_point_ct::{
    ONE_Q127, PrecomputedSigmaDenom, U384, ct_euclidean_div_i128, ct_exp_neg_q127,
    ct_lemire_cdf_target, mul_u128_u128, mul_u256_u64,
};
use super::interface::{
    DIRECT_CDF_MAX_STD_DEV, DiscreteDistributionKind, DiscreteGaussianError, GaussianWidth,
    MAX_COSET_CENTER_DENOMINATOR, MAX_GAUSSIAN_STD_DEV, MAX_GAUSSIAN_WIDTH_DENOMINATOR,
    MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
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

#[must_use]
pub(super) struct ScrubbedObservationGuard;

impl Drop for ScrubbedObservationGuard {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
        SCRUBBED_I128_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
        SCRUBBED_I64_SCALAR_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
        SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    }
}

pub(super) fn clear_scrubbed_observations() -> ScrubbedObservationGuard {
    ARMED.with(|armed| armed.set(true));
    SCRUBBED_I128_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SCALAR_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    ScrubbedObservationGuard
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

fn ref_u384_sub(lhs: &[u64; 6], rhs: &[u64; 6]) -> ([u64; 6], bool) {
    let mut out = [0_u64; 6];
    let mut borrow: u64 = 0;
    for i in 0..6 {
        let (d1, b1) = lhs[i].overflowing_sub(rhs[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    (out, borrow == 0)
}

fn ref_u384_shl(val: &[u64; 6], shift: u32) -> [u64; 6] {
    if shift == 0 {
        return *val;
    }
    let inv = 64_u32.saturating_sub(shift);
    [
        val[0].wrapping_shl(shift),
        val[1].wrapping_shl(shift) | val[0].wrapping_shr(inv),
        val[2].wrapping_shl(shift) | val[1].wrapping_shr(inv),
        val[3].wrapping_shl(shift) | val[2].wrapping_shr(inv),
        val[4].wrapping_shl(shift) | val[3].wrapping_shr(inv),
        val[5].wrapping_shl(shift) | val[4].wrapping_shr(inv),
    ]
}

fn ref_rational_delta_q127(num: &U384, den: &U384) -> (u64, u128) {
    let max_num = den.mul_u384_u64(96).limbs;
    let (_, is_ge_max) = ref_u384_sub(&num.limbs, &max_num);
    let mut rem = if is_ge_max { max_num } else { num.limbs };
    let mut int_part: u64 = 0;
    for step in 0..7_u32 {
        let k = 6_u32.saturating_sub(step);
        let shifted = ref_u384_shl(&den.limbs, k);
        let (diff, is_ge) = ref_u384_sub(&rem, &shifted);
        if is_ge {
            rem = diff;
            int_part |= 1_u64.wrapping_shl(k);
        }
    }
    let mut frac_q127: u128 = 0;
    for step in 0..127_u32 {
        let bit = 126_u32.saturating_sub(step);
        rem = ref_u384_shl(&rem, 1);
        let (diff, is_ge) = ref_u384_sub(&rem, &den.limbs);
        if is_ge {
            rem = diff;
            frac_q127 |= 1_u128.wrapping_shl(bit);
        }
    }
    (int_part, frac_q127)
}

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-GAUSSIAN-POLY-WIDE-REJECTION-SUCCESS, BRANCH-COSET-SCALARS-WIDE-REJECTION-SUCCESS
/// Contract: PrecomputedSigmaDenom matches 134-step U384 shift-subtract division bit-for-bit across narrow, power-of-2, 120-bit u128-fitting, 215-bit, and full 253-bit denominators, alongside ct_exp_neg_q127, ct_lemire_cdf_target, and ct_euclidean_div_i128.
/// Arrange: (w_num, c_den) pairs spanning (1, 1), (9, 1), (296_147, 1_000), (2^30, 1), (2^45, 1), (2^59 + 123_456, 1), (2^45, MAX_COSET_CENTER_DENOMINATOR), and (2^45 * 524_287, MAX_COSET_CENTER_DENOMINATOR) with zero, interior, boundary (96*den +/- 1), and U384::MAX numerators, plus 12 exp inputs, Lemire extremes, and signed Euclidean coset probes.
/// Act: evaluate PrecomputedSigmaDenom::delta_q127_from_u384 (and delta_q127_from_u128 where fits_u128) against the 134-step U384 reference, plus ct_exp_neg_q127, ct_lemire_cdf_target, and ct_euclidean_div_i128 boundary probes.
/// Assert: every single (int_part, frac_q127), 120-bit fits_u128 and 253-bit regime flag, exp value, Lemire target, and Euclidean coset quotient/remainder matches the exact reference bit-for-bit.
#[test]
fn fixed_point_precomputed_barrett_and_ct_primitives_match_reference_bit_for_bit() {
    // Arrange
    let denom_cases: [(u64, u64); 8] = [
        (1, 1),
        (9, 1),
        (296_147, 1_000),
        (1_u64 << 30, 1),
        (MAX_GAUSSIAN_STD_DEV, 1),
        ((1_u64 << 59) + 123_456, 1),
        (MAX_GAUSSIAN_STD_DEV, MAX_COSET_CENTER_DENOMINATOR),
        (MAX_GAUSSIAN_STD_DEV * 524_287, MAX_COSET_CENTER_DENOMINATOR),
    ];
    let ln2_q127: u128 = 0x58B9_0BFB_E8E7_BCD5_E4F1_D9CC_01F9_7B58_u128;
    let exp_cases: [(u64, u128); 12] = [
        (0_u64, 0_u128),
        (0, 1),
        (0, 0x3FFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        (0, ln2_q127.wrapping_sub(1)),
        (0, ln2_q127),
        (0, ONE_Q127.wrapping_sub(1)),
        (1, 0),
        (1, 0x1234_5678_9ABC_DEF0_FEDC_BA98_7654_3210),
        (5, 0x5555_5555_5555_5555_5555_5555_5555_5555),
        (31, 0x7AAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA),
        (88, 0x4321_8765_0123_4567_89AB_CDEF_0011_2233),
        (96, 0),
    ];
    let ref_mul_q127 = |lhs: u128, rhs: u128| -> u128 {
        let p = mul_u128_u128(lhs, rhs);
        let round_bit = (p[1].wrapping_shr(62)) & 1;
        let shifted = u128::from(p[1].wrapping_shr(63))
            | u128::from(p[2]).wrapping_shl(1)
            | u128::from(p[3]).wrapping_shl(65);
        shifted.wrapping_add(u128::from(round_bit))
    };
    let ref_exp_neg_q127 = |int_part: u64, frac_q127: u128| -> u128 {
        let mut rem_lo = frac_q127 | u128::from(int_part & 1).wrapping_shl(127);
        let mut rem_hi = int_part.wrapping_shr(1);
        let mut m: u32 = 0;
        for step in 0..8_u32 {
            let b = 7_u32.saturating_sub(step);
            let s_lo = ln2_q127.wrapping_shl(b);
            let s_hi = if b == 0 {
                0_u64
            } else {
                u64::try_from(ln2_q127.wrapping_shr(128_u32.saturating_sub(b))).unwrap_or(0)
            };
            let (d_lo, b_lo) = rem_lo.overflowing_sub(s_lo);
            let (d_hi_a, b_hi_a) = rem_hi.overflowing_sub(s_hi);
            let (d_hi, b_hi_b) = d_hi_a.overflowing_sub(u64::from(b_lo));
            if !(b_hi_a | b_hi_b) {
                rem_lo = d_lo;
                rem_hi = d_hi;
                m |= 1_u32.wrapping_shl(b);
            }
        }
        let mut acc = ONE_Q127;
        for step in 0..36_u128 {
            let j = 36_u128.saturating_sub(step);
            let inv_j = if j == 1 {
                ONE_Q127
            } else {
                let half = j.checked_div(2).unwrap_or(0);
                ONE_Q127.wrapping_add(half).checked_div(j).unwrap_or(0)
            };
            let az = ref_mul_q127(acc, rem_lo);
            let term = ref_mul_q127(az, inv_j);
            acc = ONE_Q127.wrapping_sub(term);
        }
        if m >= 128 { 0 } else { acc.wrapping_shr(m) }
    };

    // Act
    let mut barrett_results = Vec::new();
    let mut denom_regimes = Vec::new();
    for (w_num, c_den) in denom_cases {
        let wc = u128::from(w_num).wrapping_mul(u128::from(c_den));
        let wc_sq = mul_u128_u128(wc, wc);
        let den_u384 = mul_u256_u64(&wc_sq, 2);
        let pre = PrecomputedSigmaDenom::from_sigma_denom(w_num, c_den);
        denom_regimes.push((pre.fits_u128(), den_u384.limbs[3]));
        let max_num = den_u384.mul_u384_u64(96);
        let (max_minus_one, _) = ref_u384_sub(&max_num.limbs, &[1, 0, 0, 0, 0, 0]);
        let mut max_plus_one = max_num.limbs;
        let (s0, c0) = max_plus_one[0].overflowing_add(1);
        max_plus_one[0] = s0;
        if c0 {
            max_plus_one[1] = max_plus_one[1].wrapping_add(1);
        }
        let num_cases = [
            U384 { limbs: [0; 6] },
            U384 {
                limbs: [1, 0, 0, 0, 0, 0],
            },
            den_u384,
            den_u384.mul_u384_u64(7),
            U384 {
                limbs: max_minus_one,
            },
            max_num,
            U384 {
                limbs: max_plus_one,
            },
            U384 {
                limbs: [u64::MAX; 6],
            },
        ];
        for num in &num_cases {
            let expected = ref_rational_delta_q127(num, &den_u384);
            let actual = pre.delta_q127_from_u384(num);
            barrett_results.push(((actual.int_part, actual.frac_q127), expected));
            if pre.fits_u128()
                && num.limbs[2] == 0
                && num.limbs[3] == 0
                && num.limbs[4] == 0
                && num.limbs[5] == 0
            {
                let num_128 = u128::from(num.limbs[0]) | u128::from(num.limbs[1]).wrapping_shl(64);
                let fast = pre.delta_q127_from_u128(num_128);
                barrett_results.push(((fast.int_part, fast.frac_q127), expected));
            }
        }
    }
    let exp_results: Vec<(u128, u128)> = exp_cases
        .iter()
        .map(|&(int_part, frac_q127)| {
            (
                ct_exp_neg_q127(int_part, frac_q127),
                ref_exp_neg_q127(int_part, frac_q127),
            )
        })
        .collect();
    let lemire_zero = ct_lemire_cdf_target(&[0_u8; 32], 123_456_789_u128);
    let lemire_max = ct_lemire_cdf_target(&[0xFF_u8; 32], u128::MAX);
    let div_neg = ct_euclidean_div_i128(-5, 2);
    let div_max = ct_euclidean_div_i128(-i128::MAX, MAX_COSET_CENTER_DENOMINATOR);

    // Assert
    assert!(denom_regimes[5].0);
    assert!(!denom_regimes[7].0 && denom_regimes[7].1 >= (1_u64 << 60));
    for (actual, expected) in barrett_results {
        assert_eq!(actual, expected);
    }
    assert_eq!(exp_results[0].0, ONE_Q127);
    assert_eq!(exp_results[11].0, 0);
    for (actual, expected) in exp_results {
        assert_eq!(actual, expected);
    }
    assert_eq!(lemire_zero, 0);
    assert_eq!(lemire_max, u128::MAX.wrapping_sub(1));
    assert_eq!((div_neg.floor_center, div_neg.frac_num), (-3, 1));
    assert!(div_max.frac_num > 0 && div_max.frac_num < MAX_COSET_CENTER_DENOMINATOR);
    let ceil_quot = div_max
        .floor_center
        .checked_add(1)
        .expect("floor + 1 fits i128");
    let complement = MAX_COSET_CENTER_DENOMINATOR
        .checked_sub(div_max.frac_num)
        .expect("den - frac fits u64");
    assert_eq!(
        ceil_quot
            .checked_mul(i128::from(MAX_COSET_CENTER_DENOMINATOR))
            .expect("ceil_quot * den fits i128")
            .checked_sub(i128::from(complement))
            .expect("reconstructed numerator fits i128"),
        -i128::MAX
    );
} // fixed_point_precomputed_barrett_and_ct_primitives_match_reference_bit_for_bit
