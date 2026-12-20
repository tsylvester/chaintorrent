//! Unit tests proving closed-identifier metadata, boundary admission, canonical closed-set ordering, and
//! [`super::AbdlopModulusRing`] / [`super::AbdlopRingElement`] construction branches, plus thread-local `Drop`
//! zeroization observers.

#![allow(clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use crate::ntt_ring::{
    CT_MLWE_CAT3_NTT_P, CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtRingPolynomialConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    ModulusSplittingKind, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_crt_ring_polynomial, build_prime_ring_descriptor, build_ring_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRing, AbdlopModulusRingSource,
    AbdlopPolynomialRepresentation, AbdlopProjectionMatrix, AbdlopRingElement, FiatShamirStage,
    MAX_PROJECTED_COLUMNS, MAX_PROJECTION_ROWS, RejectionSamplingMode,
};
use super::mock::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopProjectionMatrixConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, build_abdlop_modulus_ring,
    build_abdlop_modulus_ring_constructor_params,
    build_abdlop_projection_matrix_constructor_params,
    build_abdlop_ring_element_constructor_params,
};
use super::mock_conformance::AbdlopCommitmentConformanceCheck;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCRUBBED_U64_SLICE_SNAPSHOTS: RefCell<Vec<Vec<u64>>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_I64_SLICE_SNAPSHOTS: RefCell<Vec<Vec<i64>>> = const { RefCell::new(Vec::new()) };
    static SCRUBBED_CLEARED_CONTAINERS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_scrubbed_u64_slice(values: &[u64]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_U64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().push(values.to_vec()));
}

pub(super) fn observe_scrubbed_i64_slice(values: &[i64]) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().push(values.to_vec()));
}

pub(super) fn observe_scrubbed_container_cleared(label: &'static str) {
    if !ARMED.with(Cell::get) {
        return;
    }
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().push(label));
}

#[must_use]
pub(super) struct ScrubbedObservationGuard;

impl Drop for ScrubbedObservationGuard {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
        SCRUBBED_U64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
        SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
        SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().clear());
    }
}

pub(super) fn clear_scrubbed_observations() -> ScrubbedObservationGuard {
    ARMED.with(|armed| armed.set(true));
    SCRUBBED_U64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| cell.borrow_mut().clear());
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| cell.borrow_mut().clear());
    ScrubbedObservationGuard
}

pub(super) fn take_scrubbed_u64_slice_snapshots() -> Vec<Vec<u64>> {
    SCRUBBED_U64_SLICE_SNAPSHOTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

pub(super) fn take_scrubbed_i64_slice_snapshots() -> Vec<Vec<i64>> {
    SCRUBBED_I64_SLICE_SNAPSHOTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

pub(super) fn take_scrubbed_cleared_containers() -> Vec<&'static str> {
    SCRUBBED_CLEARED_CONTAINERS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

/// Covers: CR-09@v2, BRANCH-BINDING-REGIME-METADATA, BRANCH-BINDING-REGIME-NAME-KNOWN, BRANCH-BINDING-REGIME-NAME-UNKNOWN
/// Contract: AbdlopBindingRegime::name, tag, try_from_name, and TryFrom<&str> map closed variants and refuse unknown spellings.
/// Arrange: AbdlopBindingRegime::ALL and counterfactual unrecognized spelling "relaxed_regime_c".
/// Act: query (name, tag) on both variants and invoke try_from_name and TryFrom<&str> on known and unknown spellings.
/// Assert: pairs match ("compressing_regime_b", 1) and ("statistically_binding_regime_a", 2), known names round-trip, and unknown returns UnknownBindingRegimeName.
#[test]
fn abdlop_binding_regime_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = AbdlopBindingRegime::ALL;
    let unknown = "relaxed_regime_c";

    // Act
    let meta = [(all[0].name(), all[0].tag()), (all[1].name(), all[1].tag())];
    let admitted_0 = (
        AbdlopBindingRegime::try_from_name(all[0].name()),
        AbdlopBindingRegime::try_from(all[0].name()),
    );
    let admitted_1 = (
        AbdlopBindingRegime::try_from_name(all[1].name()),
        AbdlopBindingRegime::try_from(all[1].name()),
    );
    let refused = AbdlopBindingRegime::try_from_name(unknown);

    // Assert
    assert_eq!(
        meta,
        [
            ("compressing_regime_b", 1_u8),
            ("statistically_binding_regime_a", 2_u8),
        ]
    );
    assert_eq!(admitted_0, (Ok(all[0]), Ok(all[0])));
    assert_eq!(admitted_1, (Ok(all[1]), Ok(all[1])));
    assert_eq!(
        refused,
        Err(AbdlopCommitmentError::UnknownBindingRegimeName {
            unrecognized_name: String::from("relaxed_regime_c"),
        })
    );
} // abdlop_binding_regime_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-11, X31, BRANCH-FS-STAGE-METADATA, BRANCH-FS-STAGE-NAME-KNOWN, BRANCH-FS-STAGE-NAME-UNKNOWN
/// Contract: FiatShamirStage::name, round_prefix, try_from_name, and TryFrom<&str> map all 4 E84 stages and refuse unknown names.
/// Arrange: FiatShamirStage::ALL across all 4 ordered QROM stages and counterfactual unknown name "parallel_stage".
/// Act: evaluate (name, round_prefix) on all 4 stages and invoke try_from_name and TryFrom<&str> across known and unknown spellings.
/// Assert: spellings and 0..=3 round prefixes match E84 specification, all 4 canonical spellings round-trip, and "parallel_stage" returns UnknownFiatShamirStageName.
#[test]
fn fiat_shamir_stage_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = FiatShamirStage::ALL;
    let unknown = "parallel_stage";

    // Act
    let meta = [
        (all[0].name(), all[0].round_prefix()),
        (all[1].name(), all[1].round_prefix()),
        (all[2].name(), all[2].round_prefix()),
        (all[3].name(), all[3].round_prefix()),
    ];
    let round_trips: Vec<_> = all
        .iter()
        .map(|s| {
            (
                FiatShamirStage::try_from_name(s.name()),
                FiatShamirStage::try_from(s.name()),
            )
        })
        .collect();
    let refused = FiatShamirStage::try_from_name(unknown);

    // Assert
    assert_eq!(
        meta,
        [
            ("projection_stage", 0_u8),
            ("aggregation_stage", 1_u8),
            ("batching_stage", 2_u8),
            ("challenge_stage", 3_u8),
        ]
    );
    for (idx, (by_fn, by_trait)) in round_trips.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_trait, Ok(all[idx]));
    }
    assert_eq!(
        refused,
        Err(AbdlopCommitmentError::UnknownFiatShamirStageName {
            unrecognized_name: String::from("parallel_stage"),
        })
    );
} // fiat_shamir_stage_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-09@v2, X29, BRANCH-REJECTION-MODE-METADATA, BRANCH-REJECTION-MODE-NAME-KNOWN, BRANCH-REJECTION-MODE-NAME-UNKNOWN
/// Contract: RejectionSamplingMode::name, tag, try_from_name, and TryFrom<&str> map all 3 rejection modes and refuse unknown names.
/// Arrange: RejectionSamplingMode::ALL across all 3 variants and counterfactual unknown spelling "floating_point_rej".
/// Act: evaluate (name, tag) across ALL and invoke try_from_name and TryFrom<&str> across known and unknown spellings.
/// Assert: pairs match ("standard_rej1", 1), ("one_time_sign_rej2", 2), ("bimodal_rej0", 3), known names round-trip, and unknown returns UnknownRejectionModeName.
#[test]
fn rejection_sampling_mode_metadata_and_name_admission_cover_known_and_unknown() {
    // Arrange
    let all = RejectionSamplingMode::ALL;
    let unknown = "floating_point_rej";

    // Act
    let meta = [
        (all[0].name(), all[0].tag()),
        (all[1].name(), all[1].tag()),
        (all[2].name(), all[2].tag()),
    ];
    let round_trips: Vec<_> = all
        .iter()
        .map(|m| {
            (
                RejectionSamplingMode::try_from_name(m.name()),
                RejectionSamplingMode::try_from(m.name()),
            )
        })
        .collect();
    let refused = RejectionSamplingMode::try_from_name(unknown);

    // Assert
    assert_eq!(
        meta,
        [
            ("standard_rej1", 1_u8),
            ("one_time_sign_rej2", 2_u8),
            ("bimodal_rej0", 3_u8),
        ]
    );
    for (idx, (by_fn, by_trait)) in round_trips.into_iter().enumerate() {
        assert_eq!(by_fn, Ok(all[idx]));
        assert_eq!(by_trait, Ok(all[idx]));
    }
    assert_eq!(
        refused,
        Err(AbdlopCommitmentError::UnknownRejectionModeName {
            unrecognized_name: String::from("floating_point_rej"),
        })
    );
} // rejection_sampling_mode_metadata_and_name_admission_cover_known_and_unknown

/// Covers: CR-09@v2, X29, BRANCH-MODULUS-RING-NOT-FIVE-MOD-EIGHT, BRANCH-MODULUS-RING-VALID
/// Contract: AbdlopModulusRing::try_new refuses IncompleteNttNative single-prime rings and admits FiveModEight single-prime and composite CRT rings.
/// Arrange: IncompleteNttNative CT_MLWE_CAT3_NTT_P single prime, FiveModEight E77_SET1_Q single prime, and (E77_SET2_P, E77_SET2_Q2) CompositeCrt on Subring128.
/// Act: invoke AbdlopModulusRing::try_new across all three ring sources and inspect degree, modulus, smallest_prime_factor, modulus_bits, and is_composite_crt.
/// Assert: IncompleteNttNative returns ModulusSplittingNotFiveModEight, while SinglePrime and CompositeCrt succeed with exact moduli and bit widths.
#[test]
fn abdlop_modulus_ring_try_new_enforces_five_mod_eight_and_computes_single_and_crt_metadata() {
    // Arrange
    let non_five_ring =
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            modulus: Some(CT_MLWE_CAT3_NTT_P),
        });
    let invalid_params =
        build_abdlop_modulus_ring_constructor_params(AbdlopModulusRingConstructorParamsOverrides {
            source: Some(AbdlopModulusRingSource::SinglePrime(non_five_ring)),
        });
    let single_params = build_abdlop_modulus_ring_constructor_params(
        AbdlopModulusRingConstructorParamsOverrides::default(),
    );
    let crt_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });

    // Act
    let invalid_res = AbdlopModulusRing::try_new(invalid_params);
    let single_ok = AbdlopModulusRing::try_new(single_params).expect("E77_SET1_Q valid");

    // Assert
    assert_eq!(
        invalid_res,
        Err(AbdlopCommitmentError::ModulusSplittingNotFiveModEight {
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        })
    );
    assert_eq!(single_ok.degree(), CyclotomicDegree::Primary256);
    assert_eq!(single_ok.modulus(), u128::from(E77_SET1_Q));
    assert_eq!(single_ok.smallest_prime_factor(), E77_SET1_Q);
    assert_eq!(single_ok.modulus_bits(), 36);
    assert!(!single_ok.is_composite_crt());

    assert_eq!(crt_ring.degree(), CyclotomicDegree::Subring128);
    assert_eq!(crt_ring.modulus(), 3_253_u128 * 660_061_u128);
    assert_eq!(crt_ring.smallest_prime_factor(), E77_SET2_P);
    assert_eq!(crt_ring.modulus_bits(), 31);
    assert!(crt_ring.is_composite_crt());
} // abdlop_modulus_ring_try_new_enforces_five_mod_eight_and_computes_single_and_crt_metadata

/// Covers: CR-09@v2, BRANCH-RING-ELEMENT-MODULUS-MISMATCH, BRANCH-RING-ELEMENT-VALID
/// Contract: AbdlopRingElement::try_new refuses mismatched SinglePrime/CompositeCrt descriptors or degrees and admits matching polynomial representations.
/// Arrange: Primary256 E77_SET1_Q ring, Subring128 E77_SET2_P polynomial, Primary256 CRT polynomial, and matching SinglePrime and CompositeCrt polynomials.
/// Act: invoke AbdlopRingElement::try_new on mismatched degree/prime, mismatched SinglePrime-vs-CRT variant, and matching SinglePrime and CompositeCrt inputs.
/// Assert: both mismatches return exact ModulusRingMismatch errors while matching SinglePrime and CompositeCrt inputs return Ok preserving modulus_ring and degree.
#[test]
fn abdlop_ring_element_try_new_refuses_descriptor_mismatches_and_admits_matching_representations() {
    // Arrange
    let primary_ring =
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default());
    let wrong_prime_desc =
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(E77_SET2_P),
        });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(wrong_prime_desc),
        coefficients: None,
    });
    let crt_poly =
        build_crt_ring_polynomial(CrtRingPolynomialConstructorParamsOverrides::default());
    let crt_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
            ),
        )),
    });

    let mismatch_prime_params =
        build_abdlop_ring_element_constructor_params(AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(primary_ring.clone()),
            polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(wrong_poly)),
        });
    let mismatch_variant_params =
        build_abdlop_ring_element_constructor_params(AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(primary_ring.clone()),
            polynomial: Some(AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                crt_poly.clone(),
            ))),
        });
    let valid_single_params =
        build_abdlop_ring_element_constructor_params(AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(primary_ring.clone()),
            polynomial: None,
        });
    let valid_crt_params =
        build_abdlop_ring_element_constructor_params(AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            polynomial: Some(AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                crt_poly,
            ))),
        });

    // Act
    let mismatch_prime_res = AbdlopRingElement::try_new(mismatch_prime_params);
    let mismatch_variant_res = AbdlopRingElement::try_new(mismatch_variant_params);
    let single_ok = AbdlopRingElement::try_new(valid_single_params).expect("matching single valid");
    let crt_ok = AbdlopRingElement::try_new(valid_crt_params).expect("matching CRT valid");

    // Assert
    assert_eq!(
        mismatch_prime_res,
        Err(AbdlopCommitmentError::ModulusRingMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            expected_modulus: u128::from(E77_SET1_Q),
            actual_degree: CyclotomicDegree::Subring128,
            actual_modulus: u128::from(E77_SET2_P),
        })
    );
    assert_eq!(
        mismatch_variant_res,
        Err(AbdlopCommitmentError::ModulusRingMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            expected_modulus: u128::from(E77_SET1_Q),
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: 3_253_u128 * 660_061_u128,
        })
    );
    assert_eq!(single_ok.modulus_ring(), &primary_ring);
    assert_eq!(single_ok.degree(), CyclotomicDegree::Primary256);
    assert_eq!(crt_ok.modulus_ring(), &crt_ring);
    assert_eq!(crt_ok.degree(), CyclotomicDegree::Primary256);
} // abdlop_ring_element_try_new_refuses_descriptor_mismatches_and_admits_matching_representations

/// Covers: CR-09@v2, CR-11, X29, X31, BRANCH-CLOSED-SET-ORDER
/// Contract: AbdlopBindingRegime, FiatShamirStage, RejectionSamplingMode, and AbdlopCommitmentConformanceCheck derive canonical Ord matching ALL.
/// Arrange: ALL slices of all four closed-set enums.
/// Act: collect reversed ALL slices into BTreeSet and collect canonical spellings into BTreeSet.
/// Assert: every ALL slice is strictly ascending under Ord and tag/round_prefix, BTreeSet reproduces ALL, and all spellings are unique.
#[test]
fn closed_sets_satisfy_canonical_ord_tags_and_btreeset_reproduction() {
    // Arrange
    let regimes = AbdlopBindingRegime::ALL;
    let stages = FiatShamirStage::ALL;
    let modes = RejectionSamplingMode::ALL;
    let checks = AbdlopCommitmentConformanceCheck::ALL;

    // Act
    let regime_set: BTreeSet<_> = regimes.iter().rev().copied().collect();
    let stage_set: BTreeSet<_> = stages.iter().rev().copied().collect();
    let mode_set: BTreeSet<_> = modes.iter().rev().copied().collect();
    let check_set: BTreeSet<_> = checks.iter().rev().copied().collect();
    let check_names: BTreeSet<&'static str> = checks.iter().map(|c| c.name()).collect();

    // Assert
    assert!(
        regimes
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(
        stages
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].round_prefix() < w[1].round_prefix())
    );
    assert!(
        modes
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].tag() < w[1].tag())
    );
    assert!(checks.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        regime_set.into_iter().collect::<Vec<_>>(),
        regimes.as_slice()
    );
    assert_eq!(stage_set.into_iter().collect::<Vec<_>>(), stages.as_slice());
    assert_eq!(mode_set.into_iter().collect::<Vec<_>>(), modes.as_slice());
    assert_eq!(check_set.into_iter().collect::<Vec<_>>(), checks.as_slice());
    assert_eq!(check_names.len(), 7);
} // closed_sets_satisfy_canonical_ord_tags_and_btreeset_reproduction

/// Covers: X29, BRANCH-PROJECTION-MATRIX-DIMENSIONS-INVALID, BRANCH-PROJECTION-MATRIX-ENTRY-INVALID, BRANCH-PROJECTION-MATRIX-VALID
/// Contract: AbdlopProjectionMatrix::try_new enforces degree-aligned row/column dimensions, exact entry count, and {-1, 0, 1} entries, admitting valid Bin_1 matrices.
/// Arrange: Subring128 constructor params with unaligned rows (130), undersized columns (64), short entries (128*128 - 1), out-of-range entry 2, and valid 128x128 {-1, 0, 1} entries.
/// Act: invoke AbdlopProjectionMatrix::try_new across all four invalid configurations and the valid configuration.
/// Assert: invalid cases return ProjectionRowsInvalid, ProjectedColumnsInvalid, MatrixDimensionMismatch, and InvalidBimodalSign(2), while valid returns Ok preserving dimensions and entries.
#[test]
fn abdlop_projection_matrix_try_new_validates_dimensions_entry_bounds_and_admits_bin1_matrix() {
    // Arrange
    let bad_rows = build_abdlop_projection_matrix_constructor_params(
        AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(130),
            projected_columns: Some(128),
            entries: Some(Vec::new()),
        },
    );
    let bad_cols = build_abdlop_projection_matrix_constructor_params(
        AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            projected_columns: Some(64),
            entries: Some(Vec::new()),
        },
    );
    let bad_len = build_abdlop_projection_matrix_constructor_params(
        AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            projected_columns: Some(128),
            entries: Some(vec![0_i8; 128 * 128 - 1]),
        },
    );
    let mut non_bin1_entries = vec![0_i8; 128 * 128];
    non_bin1_entries[17] = 2;
    let bad_entry = build_abdlop_projection_matrix_constructor_params(
        AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            projected_columns: Some(128),
            entries: Some(non_bin1_entries),
        },
    );
    let valid_params = build_abdlop_projection_matrix_constructor_params(
        AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            projected_columns: Some(128),
            entries: None,
        },
    );
    let expected_entries = valid_params.entries.clone();

    // Act
    let rows_err = AbdlopProjectionMatrix::try_new(bad_rows);
    let cols_err = AbdlopProjectionMatrix::try_new(bad_cols);
    let len_err = AbdlopProjectionMatrix::try_new(bad_len);
    let entry_err = AbdlopProjectionMatrix::try_new(bad_entry);
    let valid_ok = AbdlopProjectionMatrix::try_new(valid_params).expect("valid Bin_1 matrix");

    // Assert
    assert_eq!(
        rows_err,
        Err(AbdlopCommitmentError::ProjectionRowsInvalid {
            degree: CyclotomicDegree::Subring128,
            max_rows: MAX_PROJECTION_ROWS,
            actual_rows: 130,
        })
    );
    assert_eq!(
        cols_err,
        Err(AbdlopCommitmentError::ProjectedColumnsInvalid {
            degree: CyclotomicDegree::Subring128,
            max_columns: MAX_PROJECTED_COLUMNS,
            actual_columns: 64,
        })
    );
    assert_eq!(
        len_err,
        Err(AbdlopCommitmentError::MatrixDimensionMismatch {
            expected_rows: 128,
            expected_columns: 128,
            actual_rows: 1,
            actual_columns: 128 * 128 - 1,
        })
    );
    assert_eq!(
        entry_err,
        Err(AbdlopCommitmentError::InvalidBimodalSign { actual_sign: 2 })
    );
    assert_eq!(valid_ok.degree(), CyclotomicDegree::Subring128);
    assert_eq!(valid_ok.projection_rows(), 128);
    assert_eq!(valid_ok.projected_columns(), 128);
    assert_eq!(valid_ok.entries(), expected_entries.as_slice());
} // abdlop_projection_matrix_try_new_validates_dimensions_entry_bounds_and_admits_bin1_matrix
