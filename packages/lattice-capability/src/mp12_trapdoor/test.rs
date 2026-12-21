//! Unit tests proving closed identifier, trapdoor distribution, `[MP12]` gadget descriptor, spectral-ratio bound, and
//! canonical closed-set ordering branches of [`super`], plus shared thread-local `Drop` zeroization observers.

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, GaussianWidthConstructorParamsOverrides, TERNARY_ABS_BOUND,
    build_gaussian_width,
};
use crate::ntt_ring::{
    CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P, MAX_MODULE_DIMENSION,
    PrimeRingDescriptorConstructorParamsOverrides, build_prime_ring_descriptor,
};

use super::interface::{
    MAX_GADGET_BASE, MAX_SPECTRAL_RATIO_DENOMINATOR, MAX_TRAPDOOR_RANK, MIN_GADGET_BASE,
    MIN_TRAPDOOR_RANK, Mp12GadgetDescriptor, Mp12HintColumnKind, Mp12TrapdoorDistribution,
    Mp12TrapdoorDistributionKind, Mp12TrapdoorError, SpectralRatioBound,
};
use super::mock::{
    Mp12GadgetDescriptorConstructorParamsOverrides, SpectralRatioBoundConstructorParamsOverrides,
    build_mp12_gadget_descriptor_constructor_params, build_spectral_ratio_bound_constructor_params,
};
use super::mock_conformance::Mp12TrapdoorConformanceCheck;

const MAX_OBSERVED_SNAPSHOTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PerturbationScrubSnapshot {
    pub(super) p1_len: usize,
    pub(super) p2_len: usize,
    pub(super) w_bar_len: usize,
    pub(super) w_gad_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HintErasureSnapshot {
    pub(super) label: &'static str,
    pub(super) remaining_len: usize,
}

thread_local! {
    static ARMED_CONTAINERS: Cell<bool> = const { Cell::new(false) };
    static ARMED_HINT_ERASURE: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_TRAPDOOR_S1_SNAPSHOTS: RefCell<Vec<u128>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_PERTURBATION_LEN_SNAPSHOTS: RefCell<Vec<PerturbationScrubSnapshot>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_HINT_ERASURE_SNAPSHOTS: RefCell<Vec<HintErasureSnapshot>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_scrubbed_trapdoor(max_slot_s1_squared_q30: u128, remaining_rows: usize) {
    if !ARMED_CONTAINERS.with(Cell::get) {
        return;
    }
    SCRUBBED_TRAPDOOR_S1_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_OBSERVED_SNAPSHOTS {
            store.push(
                max_slot_s1_squared_q30.saturating_add(u128::try_from(remaining_rows).unwrap_or(0)),
            );
        }
    });
}

pub(super) fn observe_scrubbed_perturbation_counts(
    p1_len: usize,
    p2_len: usize,
    w_bar_len: usize,
    w_gad_len: usize,
) {
    if !ARMED_CONTAINERS.with(Cell::get) {
        return;
    }
    SCRUBBED_PERTURBATION_LEN_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_OBSERVED_SNAPSHOTS {
            store.push(PerturbationScrubSnapshot {
                p1_len,
                p2_len,
                w_bar_len,
                w_gad_len,
            });
        }
    });
}

pub(super) fn observe_scrubbed_hint_buffer(label: &'static str, remaining_len: usize) {
    if !ARMED_HINT_ERASURE.with(Cell::get) {
        return;
    }
    SCRUBBED_HINT_ERASURE_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_OBSERVED_SNAPSHOTS {
            store.push(HintErasureSnapshot {
                label,
                remaining_len,
            });
        }
    });
}

#[must_use]
pub(super) struct ContainerScrubObservationGuard;

impl ContainerScrubObservationGuard {
    pub(super) fn take_trapdoor_snapshots(&self) -> Vec<u128> {
        SCRUBBED_TRAPDOOR_S1_SNAPSHOTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
    }

    pub(super) fn take_perturbation_snapshots(&self) -> Vec<PerturbationScrubSnapshot> {
        SCRUBBED_PERTURBATION_LEN_SNAPSHOTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
    }
}

impl Drop for ContainerScrubObservationGuard {
    fn drop(&mut self) {
        ARMED_CONTAINERS.with(|armed| armed.set(false));
        SCRUBBED_TRAPDOOR_S1_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
        SCRUBBED_PERTURBATION_LEN_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    }
}

pub(super) fn arm_container_scrub_observations() -> ContainerScrubObservationGuard {
    SCRUBBED_TRAPDOOR_S1_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_PERTURBATION_LEN_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    ARMED_CONTAINERS.with(|armed| armed.set(true));
    ContainerScrubObservationGuard
}

#[must_use]
pub(super) struct HintErasureObservationGuard;

impl HintErasureObservationGuard {
    pub(super) fn take_hint_erasure_snapshots(&self) -> Vec<HintErasureSnapshot> {
        SCRUBBED_HINT_ERASURE_SNAPSHOTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
    }
}

impl Drop for HintErasureObservationGuard {
    fn drop(&mut self) {
        ARMED_HINT_ERASURE.with(|armed| armed.set(false));
        SCRUBBED_HINT_ERASURE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    }
}

pub(super) fn arm_hint_erasure_observations() -> HintErasureObservationGuard {
    SCRUBBED_HINT_ERASURE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    ARMED_HINT_ERASURE.with(|armed| armed.set(true));
    HintErasureObservationGuard
}

pub(super) fn is_container_scrub_armed() -> bool {
    ARMED_CONTAINERS.with(Cell::get)
}

pub(super) fn recorded_trapdoor_snapshot_count() -> usize {
    SCRUBBED_TRAPDOOR_S1_SNAPSHOTS.with(|cell| cell.borrow().len())
}

pub(super) fn recorded_perturbation_snapshot_count() -> usize {
    SCRUBBED_PERTURBATION_LEN_SNAPSHOTS.with(|cell| cell.borrow().len())
}

pub(super) fn is_hint_erasure_armed() -> bool {
    ARMED_HINT_ERASURE.with(Cell::get)
}

pub(super) fn recorded_hint_erasure_snapshot_count() -> usize {
    SCRUBBED_HINT_ERASURE_SNAPSHOTS.with(|cell| cell.borrow().len())
}

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-TRAPDOOR-DIST-KIND-METADATA, BRANCH-TRAPDOOR-DIST-KIND-NAME-KNOWN, BRANCH-TRAPDOOR-DIST-KIND-NAME-UNKNOWN
/// Contract: Mp12TrapdoorDistributionKind and Mp12TrapdoorDistribution return canonical spellings, tags, tail bounds, and admit/refuse boundary names.
/// Arrange: Mp12TrapdoorDistributionKind::ALL, all 3 Mp12TrapdoorDistribution variants (width 3/2 -> tailcut 30), and unknown name "laplace".
/// Act: evaluate name, tag, kind, coefficient_tail_bound, try_from_name, and TryFrom<&str>.
/// Assert: metadata tuples match canonical values, known names round-trip, and "laplace" returns Err(UnknownTrapdoorDistributionName).
#[test]
fn trapdoor_distribution_kind_and_descriptor_expose_metadata_and_admit_boundary_names() {
    // Arrange
    let all = Mp12TrapdoorDistributionKind::ALL;
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(3),
        denominator: Some(2),
    });
    let dist_g = Mp12TrapdoorDistribution::ZeroCenteredGaussian { width };
    let dist_cbd = Mp12TrapdoorDistribution::CenteredBinomialEta2;
    let dist_tern = Mp12TrapdoorDistribution::UniformTernary;

    // Act
    let meta = all.map(|k| (k.name(), k.tag()));
    let dist_bounds = [
        (dist_g.kind(), dist_g.coefficient_tail_bound()),
        (dist_cbd.kind(), dist_cbd.coefficient_tail_bound()),
        (dist_tern.kind(), dist_tern.coefficient_tail_bound()),
    ];
    let known_results: Vec<_> = all
        .iter()
        .map(|k| {
            (
                Mp12TrapdoorDistributionKind::try_from_name(k.name()),
                Mp12TrapdoorDistributionKind::try_from(k.name()),
            )
        })
        .collect();
    let unknown_result = Mp12TrapdoorDistributionKind::try_from_name("laplace");

    // Assert
    assert_eq!(
        meta,
        [
            ("zero_centered_gaussian", 1_u8),
            ("centered_binomial_eta2", 2_u8),
            ("uniform_ternary", 3_u8),
        ]
    );
    assert_eq!(
        dist_bounds,
        [
            (Mp12TrapdoorDistributionKind::ZeroCenteredGaussian, 30),
            (
                Mp12TrapdoorDistributionKind::CenteredBinomialEta2,
                CBD2_ABS_BOUND
            ),
            (
                Mp12TrapdoorDistributionKind::UniformTernary,
                TERNARY_ABS_BOUND
            ),
        ]
    );
    for (idx, (by_fn, by_try)) in known_results.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_try, Ok(all[idx]));
    }
    assert_eq!(
        unknown_result,
        Err(Mp12TrapdoorError::UnknownTrapdoorDistributionName {
            unrecognized_name: String::from("laplace"),
        })
    );
} // trapdoor_distribution_kind_and_descriptor_expose_metadata_and_admit_boundary_names

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-HINT-KIND-METADATA, BRANCH-HINT-KIND-NAME-KNOWN, BRANCH-HINT-KIND-NAME-UNKNOWN
/// Contract: Mp12HintColumnKind exposes canonical snake-case spellings and tags 1..=2 and admits/refuses boundary names.
/// Arrange: Mp12HintColumnKind::ALL and unrecognized spelling "raw_rz_hint".
/// Act: evaluate name, tag, try_from_name, and TryFrom<&str> on known and unknown spellings.
/// Assert: canonical spellings and tags match, known names round-trip, and "raw_rz_hint" returns Err(UnknownHintColumnKindName).
#[test]
fn hint_column_kind_exposes_metadata_and_admits_or_refuses_boundary_names() {
    // Arrange
    let all = Mp12HintColumnKind::ALL;

    // Act
    let meta = all.map(|k| (k.name(), k.tag()));
    let admitted_0 = Mp12HintColumnKind::try_from_name(all[0].name());
    let admitted_1 = Mp12HintColumnKind::try_from(all[1].name());
    let refused = Mp12HintColumnKind::try_from_name("raw_rz_hint");

    // Assert
    assert_eq!(
        meta,
        [
            ("erased_rz_linear_hint", 1_u8),
            ("planted_bezout_hint", 2_u8),
        ]
    );
    assert_eq!(admitted_0, Ok(Mp12HintColumnKind::ErasedRzLinearHint));
    assert_eq!(admitted_1, Ok(Mp12HintColumnKind::PlantedBezoutHint));
    assert_eq!(
        refused,
        Err(Mp12TrapdoorError::UnknownHintColumnKindName {
            unrecognized_name: String::from("raw_rz_hint"),
        })
    );
} // hint_column_kind_exposes_metadata_and_admits_or_refuses_boundary_names

/// Covers: CR-08@v2, E93, E94, BRANCH-GADGET-RANK-OUT-OF-BOUNDS, BRANCH-GADGET-BASE-OUT-OF-BOUNDS, BRANCH-GADGET-EXTENDED-COLUMNS-EXCEED-MAXIMUM, BRANCH-GADGET-VALID
/// Contract: Mp12GadgetDescriptor::try_new enforces rank 1..=63, base 2..=min(MAX_GADGET_BASE, p - 1), and extended_columns <= 256, computing exact gadget powers.
/// Arrange: rank 0, rank 64, base 1, base MAX_GADGET_BASE + 1, base >= p (3253), oversized extended columns (rank 20, base 2 on p = 3253 -> tau = 12), and valid E93/E94 descriptors.
/// Act: invoke Mp12GadgetDescriptor::try_new on all six invalid and two valid parameter sets.
/// Assert: each invalid input returns its exact Mp12TrapdoorError while valid power-of-2 (64) and non-power-of-2 (609) bases compute exact digits and column counts.
#[test]
fn gadget_descriptor_try_new_validates_rank_base_and_extended_columns() {
    // Arrange
    let small_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let large_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let rank_zero = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring.clone()),
            module_rank: Some(0),
            gadget_base: Some(64),
        },
    );
    let rank_over = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring.clone()),
            module_rank: Some(MAX_TRAPDOOR_RANK + 1),
            gadget_base: Some(64),
        },
    );
    let base_one = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring.clone()),
            module_rank: Some(2),
            gadget_base: Some(1),
        },
    );
    let base_over_max = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(large_ring.clone()),
            module_rank: Some(2),
            gadget_base: Some(MAX_GADGET_BASE + 1),
        },
    );
    let base_ge_p = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring.clone()),
            module_rank: Some(2),
            gadget_base: Some(E77_SET2_P),
        },
    );
    let cols_over = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring.clone()),
            module_rank: Some(20),
            gadget_base: Some(2),
        },
    );
    let valid_pow2 = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(small_ring),
            module_rank: Some(2),
            gadget_base: Some(64),
        },
    );
    let valid_609 = build_mp12_gadget_descriptor_constructor_params(
        Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(large_ring),
            module_rank: Some(11),
            gadget_base: Some(609),
        },
    );

    // Act
    let r_zero = Mp12GadgetDescriptor::try_new(rank_zero);
    let r_over = Mp12GadgetDescriptor::try_new(rank_over);
    let b_one = Mp12GadgetDescriptor::try_new(base_one);
    let b_over = Mp12GadgetDescriptor::try_new(base_over_max);
    let b_ge_p = Mp12GadgetDescriptor::try_new(base_ge_p);
    let c_over = Mp12GadgetDescriptor::try_new(cols_over);
    let ok_pow2 = Mp12GadgetDescriptor::try_new(valid_pow2).expect("b=64 valid");
    let ok_609 = Mp12GadgetDescriptor::try_new(valid_609).expect("b=609 valid");

    // Assert
    assert_eq!(
        r_zero,
        Err(Mp12TrapdoorError::RankOutOfBounds {
            min_rank: MIN_TRAPDOOR_RANK,
            max_rank: MAX_TRAPDOOR_RANK,
            actual_rank: 0,
        })
    );
    assert_eq!(
        r_over,
        Err(Mp12TrapdoorError::RankOutOfBounds {
            min_rank: MIN_TRAPDOOR_RANK,
            max_rank: MAX_TRAPDOOR_RANK,
            actual_rank: MAX_TRAPDOOR_RANK + 1,
        })
    );
    assert_eq!(
        b_one,
        Err(Mp12TrapdoorError::GadgetBaseOutOfBounds {
            min_base: MIN_GADGET_BASE,
            max_base: MAX_GADGET_BASE,
            modulus: E77_SET2_P,
            actual_base: 1,
        })
    );
    assert_eq!(
        b_over,
        Err(Mp12TrapdoorError::GadgetBaseOutOfBounds {
            min_base: MIN_GADGET_BASE,
            max_base: MAX_GADGET_BASE,
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_base: MAX_GADGET_BASE + 1,
        })
    );
    assert_eq!(
        b_ge_p,
        Err(Mp12TrapdoorError::GadgetBaseOutOfBounds {
            min_base: MIN_GADGET_BASE,
            max_base: MAX_GADGET_BASE,
            modulus: E77_SET2_P,
            actual_base: E77_SET2_P,
        })
    );
    assert_eq!(
        c_over,
        Err(Mp12TrapdoorError::ExtendedColumnsExceedMaximum {
            max_columns: MAX_MODULE_DIMENSION,
            actual_columns: 282,
        })
    );
    assert_eq!(ok_pow2.degree(), CyclotomicDegree::Subring128);
    assert_eq!(ok_pow2.gadget_digits(), 2);
    assert_eq!(ok_pow2.gadget_powers(), &[1, 64]);
    assert_eq!(
        (
            ok_pow2.semi_random_columns(),
            ok_pow2.gadget_columns(),
            ok_pow2.base_columns(),
            ok_pow2.extended_columns()
        ),
        (4, 4, 8, 10)
    );
    assert_eq!(ok_609.gadget_digits(), 4);
    assert_eq!(ok_609.extended_columns(), 68);
} // gadget_descriptor_try_new_validates_rank_base_and_extended_columns

/// Covers: CR-08@v2, E94, BRANCH-SPECTRAL-RATIO-DENOMINATOR-OUT-OF-BOUNDS, BRANCH-SPECTRAL-RATIO-BELOW-UNITY, BRANCH-SPECTRAL-RATIO-VALID
/// Contract: SpectralRatioBound::try_new refuses zero or over-limit denominators and ratios < 1 while gcd-canonicalizing valid bounds >= 1.
/// Arrange: denominator 0, denominator MAX + 1, below-unity 99/100, unity 7/7, and unreduced 150/100.
/// Act: invoke SpectralRatioBound::try_new across all five inputs.
/// Assert: invalid inputs return exact typed errors, 7/7 canonicalizes to 1/1, and 150/100 canonicalizes to 3/2.
#[test]
fn spectral_ratio_bound_try_new_validates_bounds_and_canonicalizes_by_gcd() {
    // Arrange
    let zero_den = build_spectral_ratio_bound_constructor_params(
        SpectralRatioBoundConstructorParamsOverrides {
            numerator: Some(3),
            denominator: Some(0),
        },
    );
    let over_den = build_spectral_ratio_bound_constructor_params(
        SpectralRatioBoundConstructorParamsOverrides {
            numerator: Some(2_000_000),
            denominator: Some(MAX_SPECTRAL_RATIO_DENOMINATOR + 1),
        },
    );
    let below_unity = build_spectral_ratio_bound_constructor_params(
        SpectralRatioBoundConstructorParamsOverrides {
            numerator: Some(99),
            denominator: Some(100),
        },
    );
    let unity = build_spectral_ratio_bound_constructor_params(
        SpectralRatioBoundConstructorParamsOverrides {
            numerator: Some(7),
            denominator: Some(7),
        },
    );
    let unreduced = build_spectral_ratio_bound_constructor_params(
        SpectralRatioBoundConstructorParamsOverrides {
            numerator: Some(150),
            denominator: Some(100),
        },
    );

    // Act
    let res_zero = SpectralRatioBound::try_new(zero_den);
    let res_over = SpectralRatioBound::try_new(over_den);
    let res_below = SpectralRatioBound::try_new(below_unity);
    let ok_unity = SpectralRatioBound::try_new(unity).expect("7/7 valid");
    let ok_unreduced = SpectralRatioBound::try_new(unreduced).expect("150/100 valid");

    // Assert
    assert_eq!(
        res_zero,
        Err(Mp12TrapdoorError::SpectralRatioDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_SPECTRAL_RATIO_DENOMINATOR,
            actual_denominator: 0,
        })
    );
    assert_eq!(
        res_over,
        Err(Mp12TrapdoorError::SpectralRatioDenominatorOutOfBounds {
            min_denominator: 1,
            max_denominator: MAX_SPECTRAL_RATIO_DENOMINATOR,
            actual_denominator: MAX_SPECTRAL_RATIO_DENOMINATOR + 1,
        })
    );
    assert_eq!(
        res_below,
        Err(Mp12TrapdoorError::SpectralRatioBelowUnity {
            numerator: 99,
            denominator: 100,
        })
    );
    assert_eq!((ok_unity.numerator(), ok_unity.denominator()), (1, 1));
    assert_eq!(
        (ok_unreduced.numerator(), ok_unreduced.denominator()),
        (3, 2)
    );
} // spectral_ratio_bound_try_new_validates_bounds_and_canonicalizes_by_gcd

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-CLOSED-SET-ORDER
/// Contract: Mp12TrapdoorDistributionKind, Mp12TrapdoorDistribution, Mp12HintColumnKind, and Mp12TrapdoorConformanceCheck derive canonical total Ord.
/// Arrange: ALL slices of the 3 parameterless closed sets plus parameterized Mp12TrapdoorDistribution variants in declared order.
/// Act: collect reversed sets into BTreeSet, query Mp12TrapdoorConformanceCheck::name spellings, and compare adjacent elements under Ord and tag.
/// Assert: every ALL slice ascends strictly under Ord and tag, parameterized ZeroCenteredGaussian orders by GaussianWidth, BTreeSet reproduces ALL, and all 7 conformance check spellings are distinct.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    // Arrange
    let dist_kinds = Mp12TrapdoorDistributionKind::ALL;
    let hint_kinds = Mp12HintColumnKind::ALL;
    let conf_checks = Mp12TrapdoorConformanceCheck::ALL;
    let w1 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(3),
        denominator: Some(2),
    });
    let w2 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(5),
        denominator: Some(2),
    });
    let ordered_dists = [
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: w1 },
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: w2 },
        Mp12TrapdoorDistribution::CenteredBinomialEta2,
        Mp12TrapdoorDistribution::UniformTernary,
    ];

    // Act
    let dist_kind_set: BTreeSet<_> = dist_kinds.iter().rev().copied().collect();
    let hint_kind_set: BTreeSet<_> = hint_kinds.iter().rev().copied().collect();
    let conf_check_set: BTreeSet<_> = conf_checks.iter().rev().copied().collect();
    let dist_set: BTreeSet<_> = ordered_dists.iter().rev().copied().collect();
    let conf_names: BTreeSet<&'static str> = conf_checks.iter().map(|c| c.name()).collect();

    // Assert
    assert!(
        dist_kinds
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        hint_kinds
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(conf_checks.windows(2).all(|w| w[0] < w[1]));
    assert!(ordered_dists.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        dist_kind_set.into_iter().collect::<Vec<_>>(),
        dist_kinds.as_slice()
    );
    assert_eq!(
        hint_kind_set.into_iter().collect::<Vec<_>>(),
        hint_kinds.as_slice()
    );
    assert_eq!(
        conf_check_set.into_iter().collect::<Vec<_>>(),
        conf_checks.as_slice()
    );
    assert_eq!(
        dist_set.into_iter().collect::<Vec<_>>(),
        ordered_dists.as_slice()
    );
    assert_eq!(conf_names.len(), 7);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
