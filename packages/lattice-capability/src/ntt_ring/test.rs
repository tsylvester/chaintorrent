//! Unit tests proving closed identifier and `PrimeRingDescriptor` / `CompositeCrtRingDescriptor` branches of
//! [`super`], plus shared thread-local `Drop` zeroization observers.

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use canonical_codec::field_frame::MERKLE_U64LE_BYTES;

use super::interface::{
    CT_MLWE_CAT3_NTT_P, CompositeCrtRingDescriptor, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    E77_SET2_Q2, LatticeRingError, MAX_PRIME_MODULUS, MIN_PRIME_MODULUS, ModulusSplittingKind,
    PrimeRingDescriptor, QuadraticSlot, RING_DEGREE_PRIMARY, RING_DEGREE_ZKP, SignedRingOperation,
};
use super::mock::{
    CompositeCrtRingDescriptorConstructorParamsOverrides,
    PrimeRingDescriptorConstructorParamsOverrides,
    build_composite_crt_ring_descriptor_constructor_params, build_prime_ring_descriptor,
    build_prime_ring_descriptor_constructor_params,
};

const MAX_SCRUBBED_OBSERVATION_SNAPSHOTS: usize = 64;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_U64_SNAPSHOTS: RefCell<Vec<Vec<u64>>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_I64_SNAPSHOTS: RefCell<Vec<Vec<i64>>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_SLOT_SNAPSHOTS: RefCell<Vec<Vec<QuadraticSlot>>> = const { RefCell::new(Vec::new()) };
}

pub(super) struct ScrubbedObservationGuard;

impl Drop for ScrubbedObservationGuard {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
        SCRUBBED_U64_SNAPSHOTS.with(|cell| {
            let mut store = cell.borrow_mut();
            store.clear();
            store.shrink_to_fit();
        });
        SCRUBBED_I64_SNAPSHOTS.with(|cell| {
            let mut store = cell.borrow_mut();
            store.clear();
            store.shrink_to_fit();
        });
        SCRUBBED_SLOT_SNAPSHOTS.with(|cell| {
            let mut store = cell.borrow_mut();
            store.clear();
            store.shrink_to_fit();
        });
    }
}

pub(super) fn observe_scrubbed_u64_slice(values: &[u64]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_U64_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_SCRUBBED_OBSERVATION_SNAPSHOTS {
            store.push(values.to_vec());
        }
    });
}

pub(super) fn observe_scrubbed_i64_slice(values: &[i64]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_I64_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_SCRUBBED_OBSERVATION_SNAPSHOTS {
            store.push(values.to_vec());
        }
    });
}

pub(super) fn observe_scrubbed_slot_slice(slots: &[QuadraticSlot]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_SLOT_SNAPSHOTS.with(|cell| {
        let mut store = cell.borrow_mut();
        if store.len() < MAX_SCRUBBED_OBSERVATION_SNAPSHOTS {
            store.push(slots.to_vec());
        }
    });
}

#[must_use]
pub(super) fn arm_scrubbed_observations() -> ScrubbedObservationGuard {
    SCRUBBED_U64_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_SLOT_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    ARMED.with(|armed| armed.set(true));
    ScrubbedObservationGuard
}

pub(super) fn take_scrubbed_u64_snapshots() -> Vec<Vec<u64>> {
    SCRUBBED_U64_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub(super) fn take_scrubbed_i64_snapshots() -> Vec<Vec<i64>> {
    SCRUBBED_I64_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub(super) fn take_scrubbed_slot_snapshots() -> Vec<Vec<QuadraticSlot>> {
    SCRUBBED_SLOT_SNAPSHOTS.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// Covers: CR-08@v2, E93@v2, BRANCH-DEGREE-METADATA
/// Contract: CyclotomicDegree::name, degree, ntt_layers, and quadratic_slots map Primary256 and Subring128 to distinct canonical constants.
/// Arrange: all closed CyclotomicDegree::ALL variants.
/// Act: evaluate name, degree, ntt_layers, and quadratic_slots on Primary256 and Subring128.
/// Assert: Primary256 returns ("d256", 256, 7, 128), Subring128 returns ("d128", 128, 6, 64), and spellings are distinct.
#[test]
fn cyclotomic_degree_metadata_returns_distinct_canonical_dimensions() {
    // Arrange
    let variants = CyclotomicDegree::ALL;

    // Act
    let primary_meta = (
        variants[0].name(),
        variants[0].degree(),
        variants[0].ntt_layers(),
        variants[0].quadratic_slots(),
    );
    let subring_meta = (
        variants[1].name(),
        variants[1].degree(),
        variants[1].ntt_layers(),
        variants[1].quadratic_slots(),
    );

    // Assert
    assert_eq!(primary_meta, ("d256", 256, 7, 128));
    assert_eq!(subring_meta, ("d128", 128, 6, 64));
    let spellings: BTreeSet<&'static str> = [primary_meta.0, subring_meta.0].into_iter().collect();
    assert_eq!(spellings.len(), 2);
} // cyclotomic_degree_metadata_returns_distinct_canonical_dimensions

/// Covers: CR-08@v2, E93@v2, BRANCH-DEGREE-ADMIT-KNOWN, BRANCH-DEGREE-REFUSE-UNSUPPORTED
/// Contract: CyclotomicDegree::try_from_degree admits 256 and 128 and refuses unsupported dimensions with UnsupportedCyclotomicDegree.
/// Arrange: supported degrees 256 and 128 alongside unsupported counterfactual degree 512.
/// Act: call CyclotomicDegree::try_from_degree on 256, 128, and 512.
/// Assert: 256 and 128 return Ok variants while 512 returns Err(UnsupportedCyclotomicDegree { actual_degree: 512 }).
#[test]
fn cyclotomic_degree_try_from_degree_admits_known_and_refuses_unsupported() {
    // Arrange
    let known_primary = RING_DEGREE_PRIMARY;
    let known_subring = RING_DEGREE_ZKP;
    let unsupported = 512_usize;

    // Act
    let primary_res = CyclotomicDegree::try_from_degree(known_primary);
    let subring_res = CyclotomicDegree::try_from_degree(known_subring);
    let unsupported_res = CyclotomicDegree::try_from_degree(unsupported);

    // Assert
    assert_eq!(primary_res, Ok(CyclotomicDegree::Primary256));
    assert_eq!(subring_res, Ok(CyclotomicDegree::Subring128));
    assert_eq!(
        unsupported_res,
        Err(LatticeRingError::UnsupportedCyclotomicDegree { actual_degree: 512 })
    );
} // cyclotomic_degree_try_from_degree_admits_known_and_refuses_unsupported

/// Covers: CR-08@v2, E93@v2, BRANCH-DEGREE-NAME-KNOWN, BRANCH-DEGREE-NAME-UNKNOWN
/// Contract: CyclotomicDegree::try_from_name and TryFrom<&str> admit "d256" and "d128" and refuse unknown spellings.
/// Arrange: valid spellings "d256" and "d128" plus unrecognized boundary spelling "d512".
/// Act: invoke CyclotomicDegree::try_from_name and CyclotomicDegree::try_from on all three strings.
/// Assert: known spellings admit Primary256 and Subring128 while "d512" returns Err(UnknownCyclotomicDegreeName).
#[test]
fn cyclotomic_degree_try_from_name_admits_known_and_refuses_unknown() {
    // Arrange
    let primary_str = "d256";
    let subring_str = "d128";
    let unknown_str = "d512";

    // Act
    let primary_res = CyclotomicDegree::try_from_name(primary_str);
    let subring_res = CyclotomicDegree::try_from(subring_str);
    let unknown_res = CyclotomicDegree::try_from_name(unknown_str);

    // Assert
    assert_eq!(primary_res, Ok(CyclotomicDegree::Primary256));
    assert_eq!(subring_res, Ok(CyclotomicDegree::Subring128));
    assert_eq!(
        unknown_res,
        Err(LatticeRingError::UnknownCyclotomicDegreeName {
            unrecognized_name: String::from("d512"),
        })
    );
} // cyclotomic_degree_try_from_name_admits_known_and_refuses_unknown

/// Covers: CR-08@v2, E93@v2, BRANCH-SPLITTING-KIND-NAME, BRANCH-SIGNED-OP-NAME@v2
/// Contract: ModulusSplittingKind::name and SignedRingOperation::name map every closed variant to its distinct canonical spelling.
/// Arrange: ModulusSplittingKind::ALL and SignedRingOperation::ALL.
/// Act: read canonical spellings across both closed identifier arrays.
/// Assert: exact expected snake-case strings are returned with zero duplicate spellings.
#[test]
fn splitting_kind_and_signed_operation_names_are_distinct_and_canonical() {
    // Arrange
    let splitting_all = ModulusSplittingKind::ALL;
    let signed_ops_all = SignedRingOperation::ALL;

    // Act
    let splitting_names = [splitting_all[0].name(), splitting_all[1].name()];
    let signed_op_names = [
        signed_ops_all[0].name(),
        signed_ops_all[1].name(),
        signed_ops_all[2].name(),
        signed_ops_all[3].name(),
    ];

    // Assert
    assert_eq!(splitting_names, ["five_mod_eight", "incomplete_ntt_native"]);
    assert_eq!(
        signed_op_names,
        [
            "signed_add",
            "signed_sub",
            "signed_negacyclic_mul",
            "signed_negacyclic_inner_product",
        ]
    );
    assert_eq!(
        splitting_names.into_iter().collect::<BTreeSet<_>>().len(),
        2
    );
    assert_eq!(
        signed_op_names.into_iter().collect::<BTreeSet<_>>().len(),
        4
    );
} // splitting_kind_and_signed_operation_names_are_distinct_and_canonical

/// Covers: CR-08@v2, E93@v2, BRANCH-PRIME-RING-MODULUS-OUT-OF-BOUNDS, BRANCH-PRIME-RING-COMPOSITE-MODULUS, BRANCH-PRIME-RING-INCOMPATIBLE-SPLITTING
/// Contract: PrimeRingDescriptor::try_new refuses out-of-bounds moduli, composite moduli, and primes satisfying neither p ≡ 5 mod 8 nor d | (p - 1).
/// Arrange: under-minimum modulus 3, over-62-bit modulus MAX_PRIME_MODULUS + 1, composite 21 ≡ 5 mod 8, and prime 17 (1 mod 8, 128 ∤ 16) alongside valid prime 5.
/// Act: invoke PrimeRingDescriptor::try_new on each parameter set.
/// Assert: each invalid parameter set returns its exact typed LatticeRingError while modulus 5 succeeds.
#[test]
fn prime_ring_descriptor_try_new_refuses_out_of_bounds_composite_and_incompatible_primes() {
    // Arrange
    let under_min = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(3),
        },
    );
    let over_max = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(MAX_PRIME_MODULUS + 1),
        },
    );
    let composite_odd = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(21),
        },
    );
    let incompatible_prime = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(17),
        },
    );
    let valid_min = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(MIN_PRIME_MODULUS),
        },
    );

    // Act
    let under_res = PrimeRingDescriptor::try_new(under_min);
    let over_res = PrimeRingDescriptor::try_new(over_max);
    let composite_res = PrimeRingDescriptor::try_new(composite_odd);
    let incompatible_res = PrimeRingDescriptor::try_new(incompatible_prime);
    let valid_res = PrimeRingDescriptor::try_new(valid_min);

    // Assert
    assert_eq!(
        under_res,
        Err(LatticeRingError::ModulusOutOfBounds {
            min_modulus: MIN_PRIME_MODULUS,
            max_modulus: MAX_PRIME_MODULUS,
            actual_modulus: 3,
        })
    );
    assert_eq!(
        over_res,
        Err(LatticeRingError::ModulusOutOfBounds {
            min_modulus: MIN_PRIME_MODULUS,
            max_modulus: MAX_PRIME_MODULUS,
            actual_modulus: MAX_PRIME_MODULUS + 1,
        })
    );
    assert_eq!(
        composite_res,
        Err(LatticeRingError::CompositeModulus { modulus: 21 })
    );
    assert_eq!(
        incompatible_res,
        Err(LatticeRingError::IncompatibleModulusSplitting {
            degree: CyclotomicDegree::Subring128,
            modulus: 17,
        })
    );
    assert!(valid_res.is_ok());
} // prime_ring_descriptor_try_new_refuses_out_of_bounds_composite_and_incompatible_primes

/// Covers: CR-08@v2, E93@v2, BRANCH-PRIME-RING-VALID-FIVE-MOD-EIGHT, BRANCH-PRIME-RING-VALID-INCOMPLETE-NTT-NATIVE
/// Contract: PrimeRingDescriptor::try_new admits FiveModEight and IncompleteNttNative primes and exposes degree, modulus, splitting_kind, modulus_bits, and u64le_byte_length.
/// Arrange: E77_SET1_Q on Primary256 and CT_MLWE_CAT3_NTT_P on Subring128.
/// Act: construct both PrimeRingDescriptor instances via PrimeRingDescriptor::try_new.
/// Assert: getters match expected degree, modulus, splitting kind, bit width 36, and 2048/1024 byte lengths.
#[test]
fn prime_ring_descriptor_try_new_admits_five_mod_eight_and_ntt_native_primes() {
    // Arrange
    let five_params = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            modulus: Some(E77_SET1_Q),
        },
    );
    let ntt_params = build_prime_ring_descriptor_constructor_params(
        PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(CT_MLWE_CAT3_NTT_P),
        },
    );

    // Act
    let five_ring = PrimeRingDescriptor::try_new(five_params).expect("E77_SET1_Q valid");
    let ntt_ring = PrimeRingDescriptor::try_new(ntt_params).expect("CT_MLWE_CAT3_NTT_P valid");

    // Assert
    assert_eq!(five_ring.degree(), CyclotomicDegree::Primary256);
    assert_eq!(five_ring.modulus(), E77_SET1_Q);
    assert_eq!(
        five_ring.splitting_kind(),
        ModulusSplittingKind::FiveModEight
    );
    assert_eq!(five_ring.modulus_bits(), 36);
    assert_eq!(five_ring.u64le_byte_length(), 256 * MERKLE_U64LE_BYTES);
    assert_eq!(ntt_ring.degree(), CyclotomicDegree::Subring128);
    assert_eq!(ntt_ring.modulus(), CT_MLWE_CAT3_NTT_P);
    assert_eq!(
        ntt_ring.splitting_kind(),
        ModulusSplittingKind::IncompleteNttNative
    );
    assert_eq!(ntt_ring.modulus_bits(), 36);
    assert_eq!(ntt_ring.u64le_byte_length(), 128 * MERKLE_U64LE_BYTES);
} // prime_ring_descriptor_try_new_admits_five_mod_eight_and_ntt_native_primes

/// Covers: CR-08@v2, E93@v2, BRANCH-CRT-RING-DEGREE-MISMATCH, BRANCH-CRT-RING-NOT-FIVE-MOD-EIGHT, BRANCH-CRT-RING-DUPLICATE-PRIMES, BRANCH-CRT-RING-VALID
/// Contract: CompositeCrtRingDescriptor::try_new enforces shared degree, FiveModEight splitting on both factors, and distinct moduli, computing q = p * q_2 and p^{-1} mod q_2.
/// Arrange: mismatched-degree rings, IncompleteNttNative primary/auxiliary rings, duplicate E77_SET2_P rings, and valid (3253, 660061) pair.
/// Act: invoke CompositeCrtRingDescriptor::try_new across all five configurations.
/// Assert: each invalid configuration returns its exact typed error and (3253, 660061) yields q = 2_147_178_433 with (3253 * inv) % 660061 == 1.
#[test]
fn composite_crt_ring_descriptor_try_new_validates_factors_and_computes_garner_inverse() {
    // Arrange
    let primary_d256 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_P),
    });
    let aux_d128 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let ntt_d256 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let aux_d256 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_Q2),
    });

    // Act
    let degree_err = CompositeCrtRingDescriptor::try_new(
        build_composite_crt_ring_descriptor_constructor_params(
            CompositeCrtRingDescriptorConstructorParamsOverrides {
                primary_ring: Some(primary_d256.clone()),
                auxiliary_ring: Some(aux_d128),
            },
        ),
    );
    let primary_split_err = CompositeCrtRingDescriptor::try_new(
        build_composite_crt_ring_descriptor_constructor_params(
            CompositeCrtRingDescriptorConstructorParamsOverrides {
                primary_ring: Some(ntt_d256.clone()),
                auxiliary_ring: Some(aux_d256.clone()),
            },
        ),
    );
    let aux_split_err = CompositeCrtRingDescriptor::try_new(
        build_composite_crt_ring_descriptor_constructor_params(
            CompositeCrtRingDescriptorConstructorParamsOverrides {
                primary_ring: Some(primary_d256.clone()),
                auxiliary_ring: Some(ntt_d256),
            },
        ),
    );
    let dup_err = CompositeCrtRingDescriptor::try_new(
        build_composite_crt_ring_descriptor_constructor_params(
            CompositeCrtRingDescriptorConstructorParamsOverrides {
                primary_ring: Some(primary_d256.clone()),
                auxiliary_ring: Some(primary_d256.clone()),
            },
        ),
    );
    let valid = CompositeCrtRingDescriptor::try_new(
        build_composite_crt_ring_descriptor_constructor_params(
            CompositeCrtRingDescriptorConstructorParamsOverrides {
                primary_ring: Some(primary_d256),
                auxiliary_ring: Some(aux_d256),
            },
        ),
    )
    .expect("distinct FiveModEight CRT pair valid");

    // Assert
    assert_eq!(
        degree_err,
        Err(LatticeRingError::CrtDegreeMismatch {
            primary_degree: CyclotomicDegree::Primary256,
            auxiliary_degree: CyclotomicDegree::Subring128,
        })
    );
    assert_eq!(
        primary_split_err,
        Err(LatticeRingError::CrtSplittingNotFiveModEight {
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        })
    );
    assert_eq!(
        aux_split_err,
        Err(LatticeRingError::CrtSplittingNotFiveModEight {
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        })
    );
    assert_eq!(
        dup_err,
        Err(LatticeRingError::DuplicateCrtPrimes {
            modulus: E77_SET2_P,
        })
    );
    assert_eq!(valid.degree(), CyclotomicDegree::Primary256);
    assert_eq!(valid.composite_modulus(), 2_147_178_433_u128);
    assert_eq!(
        (u128::from(E77_SET2_P) * u128::from(valid.primary_inv_mod_auxiliary()))
            % u128::from(E77_SET2_Q2),
        1_u128
    );
} // composite_crt_ring_descriptor_try_new_validates_factors_and_computes_garner_inverse

/// Covers: CR-08@v2, CR-09@v2, E93@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: CyclotomicDegree, ModulusSplittingKind, SignedRingOperation, and LatticeRingConformanceCheck derive total Ord matching their ALL slices.
/// Arrange: ALL slices of CyclotomicDegree, ModulusSplittingKind, SignedRingOperation, and LatticeRingConformanceCheck.
/// Act: verify strict ascending Ord windows across each ALL slice and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::mock_conformance::LatticeRingConformanceCheck;

    fn check_ordered<T: Copy + Ord>(all: &[T]) -> (bool, Vec<T>) {
        let strictly_ascending = all.windows(2).all(|w| w[0] < w[1]);
        let collected = all
            .iter()
            .rev()
            .copied()
            .collect::<BTreeSet<T>>()
            .into_iter()
            .collect();
        (strictly_ascending, collected)
    }

    // Arrange
    let degrees = CyclotomicDegree::ALL;
    let splittings = ModulusSplittingKind::ALL;
    let signed_ops = SignedRingOperation::ALL;
    let checks = LatticeRingConformanceCheck::ALL;

    // Act
    let (degrees_asc, degrees_set) = check_ordered(&degrees);
    let (splittings_asc, splittings_set) = check_ordered(&splittings);
    let (signed_ops_asc, signed_ops_set) = check_ordered(&signed_ops);
    let (checks_asc, checks_set) = check_ordered(&checks);

    // Assert
    assert!(degrees_asc);
    assert!(splittings_asc);
    assert!(signed_ops_asc);
    assert!(checks_asc);
    assert_eq!(degrees_set.as_slice(), degrees.as_slice());
    assert_eq!(splittings_set.as_slice(), splittings.as_slice());
    assert_eq!(signed_ops_set.as_slice(), signed_ops.as_slice());
    assert_eq!(checks_set.as_slice(), checks.as_slice());
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
