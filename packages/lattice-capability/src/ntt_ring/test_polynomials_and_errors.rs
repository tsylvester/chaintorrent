//! Unit tests proving polynomial value-object constructors, `Drop` zeroization across `RingPolynomial`,
//! `SignedPolynomial`, and `NttPolynomial`, and secret-free `Display`/`Error::source` across all `32`
//! [`super::LatticeRingError`] variants.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use canonical_codec::field_frame::EndianBoundaryError;

use super::interface::{
    CT_MLWE_CAT3_NTT_P, CrtRingPolynomial, CyclotomicDegree, E77_SET1_Q, E77_SET2_P, E77_SET2_Q2,
    LatticeRingError, MAX_PRIME_MODULUS, MIN_PRIME_MODULUS, ModulusSplittingKind, RING_DEGREE_ZKP,
    RingPolynomial, SignedPolynomial, SignedRingOperation,
};
use super::mock::{
    CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtRingPolynomialConstructorParamsOverrides, NttPolynomialOverrides,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_crt_ring_polynomial, build_crt_ring_polynomial_constructor_params, build_ntt_polynomial,
    build_prime_ring_descriptor, build_ring_polynomial, build_ring_polynomial_constructor_params,
    build_signed_polynomial, build_signed_polynomial_constructor_params,
};
use super::test::{
    arm_scrubbed_observations, take_scrubbed_i64_snapshots, take_scrubbed_slot_snapshots,
    take_scrubbed_u64_snapshots,
};

/// Covers: CR-08@v2, E93@v2, BRANCH-RING-POLY-COUNT-MISMATCH, BRANCH-RING-POLY-LOWEST-INDEX-EXCEEDS-MODULUS, BRANCH-RING-POLY-VALID
/// Contract: RingPolynomial::try_new checks coefficient count first, halts at the lowest residue >= modulus, and admits canonical residues.
/// Arrange: Subring128 ring (p = 3253), wrong-length 127-element vector, vector with residues >= 3253 at indices 3 and 9, and canonical vector.
/// Act: invoke RingPolynomial::try_new on all three parameter sets.
/// Assert: wrong length returns CoefficientCountMismatch, out-of-range vector reports lowest index 3, and valid vector admits RingPolynomial.
#[test]
fn ring_polynomial_try_new_enforces_count_and_lowest_index_residue_bound() {
    // Arrange
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let short_params =
        build_ring_polynomial_constructor_params(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring.clone()),
            coefficients: Some(vec![0_u64; 127]),
        });
    let mut bad_coeffs = vec![3_252_u64; RING_DEGREE_ZKP];
    bad_coeffs[3] = E77_SET2_P;
    bad_coeffs[9] = E77_SET2_P + 7;
    let bad_params =
        build_ring_polynomial_constructor_params(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring.clone()),
            coefficients: Some(bad_coeffs),
        });
    let valid_params =
        build_ring_polynomial_constructor_params(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring.clone()),
            coefficients: Some(vec![42_u64; RING_DEGREE_ZKP]),
        });

    // Act
    let short_res = RingPolynomial::try_new(short_params);
    let bad_res = RingPolynomial::try_new(bad_params);
    let valid_poly = RingPolynomial::try_new(valid_params).expect("canonical residues valid");

    // Assert
    assert_eq!(
        short_res,
        Err(LatticeRingError::CoefficientCountMismatch {
            expected_count: RING_DEGREE_ZKP,
            actual_count: 127,
        })
    );
    assert_eq!(
        bad_res,
        Err(LatticeRingError::ResidueExceedsModulus {
            index: 3,
            modulus: E77_SET2_P,
            actual_residue: E77_SET2_P,
        })
    );
    assert_eq!(valid_poly.degree(), CyclotomicDegree::Subring128);
    assert_eq!(valid_poly.ring(), &ring);
    assert_eq!(valid_poly.coefficients()[0], 42);
} // ring_polynomial_try_new_enforces_count_and_lowest_index_residue_bound

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-POLY-COUNT-MISMATCH, BRANCH-SIGNED-POLY-LOWEST-INDEX-MIN-OVERFLOW, BRANCH-SIGNED-POLY-VALID
/// Contract: SignedPolynomial::try_new checks degree count first, halts at the lowest i64::MIN entry, and admits (-i64::MAX)..=i64::MAX.
/// Arrange: Subring128 wrong-length 129-element vector, vector carrying i64::MIN at indices 4 and 11 (with -i64::MAX at index 0), and extreme valid vector.
/// Act: invoke SignedPolynomial::try_new on all three parameter sets.
/// Assert: wrong length returns CoefficientCountMismatch, i64::MIN reports lowest index 4, and (-i64::MAX, i64::MAX) succeeds.
#[test]
fn signed_polynomial_try_new_enforces_count_and_lowest_index_min_exclusion() {
    // Arrange
    let wrong_len =
        build_signed_polynomial_constructor_params(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficients: Some(vec![0_i64; 129]),
        });
    let mut min_coeffs = vec![-i64::MAX; RING_DEGREE_ZKP];
    min_coeffs[4] = i64::MIN;
    min_coeffs[11] = i64::MIN;
    let min_params =
        build_signed_polynomial_constructor_params(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficients: Some(min_coeffs),
        });
    let mut valid_coeffs = vec![-i64::MAX; RING_DEGREE_ZKP];
    valid_coeffs[1] = i64::MAX;
    let valid_params =
        build_signed_polynomial_constructor_params(SignedPolynomialConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficients: Some(valid_coeffs),
        });

    // Act
    let wrong_res = SignedPolynomial::try_new(wrong_len);
    let min_res = SignedPolynomial::try_new(min_params);
    let valid_poly =
        SignedPolynomial::try_new(valid_params).expect("extremes in (-i64::MAX)..=i64::MAX valid");

    // Assert
    assert_eq!(
        wrong_res,
        Err(LatticeRingError::CoefficientCountMismatch {
            expected_count: RING_DEGREE_ZKP,
            actual_count: 129,
        })
    );
    assert_eq!(
        min_res,
        Err(LatticeRingError::SignedCoefficientMinOverflow { index: 4 })
    );
    assert_eq!(valid_poly.degree(), CyclotomicDegree::Subring128);
    assert_eq!(valid_poly.coefficients()[0], -i64::MAX);
    assert_eq!(valid_poly.coefficients()[1], i64::MAX);
} // signed_polynomial_try_new_enforces_count_and_lowest_index_min_exclusion

/// Covers: CR-08@v2, E93@v2, BRANCH-CRT-POLY-PRIMARY-MISMATCH, BRANCH-CRT-POLY-AUXILIARY-MISMATCH, BRANCH-CRT-POLY-VALID
/// Contract: CrtRingPolynomial::try_new validates primary ring descriptor first, then auxiliary ring descriptor, and admits aligned pairs.
/// Arrange: CompositeCrtRingDescriptor (3253, 660061), unrelated ring (E77_SET1_Q), mismatched primary, mismatched auxiliary, and aligned pair.
/// Act: invoke CrtRingPolynomial::try_new across all three parameter sets.
/// Assert: primary mismatch takes precedence, auxiliary mismatch is caught next, and aligned pair exposes crt_ring, primary, and auxiliary.
#[test]
fn crt_ring_polynomial_try_new_checks_primary_then_auxiliary_descriptors() {
    // Arrange
    let crt_ring = build_composite_crt_ring_descriptor(
        CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
    );
    let unrelated_ring =
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            modulus: Some(E77_SET1_Q),
        });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(unrelated_ring),
        coefficients: None,
    });

    // Act
    let primary_err = CrtRingPolynomial::try_new(build_crt_ring_polynomial_constructor_params(
        CrtRingPolynomialConstructorParamsOverrides {
            crt_ring: Some(crt_ring.clone()),
            primary: Some(wrong_poly.clone()),
            auxiliary: Some(wrong_poly.clone()),
        },
    ));
    let aux_err = CrtRingPolynomial::try_new(build_crt_ring_polynomial_constructor_params(
        CrtRingPolynomialConstructorParamsOverrides {
            crt_ring: Some(crt_ring.clone()),
            primary: None,
            auxiliary: Some(wrong_poly),
        },
    ));
    let valid = build_crt_ring_polynomial(CrtRingPolynomialConstructorParamsOverrides {
        crt_ring: Some(crt_ring.clone()),
        primary: None,
        auxiliary: None,
    });

    // Assert
    assert_eq!(
        primary_err,
        Err(LatticeRingError::RingDescriptorMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            expected_modulus: E77_SET2_P,
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: E77_SET1_Q,
        })
    );
    assert_eq!(
        aux_err,
        Err(LatticeRingError::RingDescriptorMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            expected_modulus: E77_SET2_Q2,
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: E77_SET1_Q,
        })
    );
    assert_eq!(valid.crt_ring(), &crt_ring);
    assert_eq!(valid.primary().ring(), crt_ring.primary_ring());
    assert_eq!(valid.auxiliary().ring(), crt_ring.auxiliary_ring());
} // crt_ring_polynomial_try_new_checks_primary_then_auxiliary_descriptors

/// Covers: CR-08@v2, CR-09@v2, E93@v2, BRANCH-POLYNOMIAL-DROP-ZEROIZES-BUFFERS@v2
/// Contract: dropping RingPolynomial, SignedPolynomial, and NttPolynomial scrubs every private buffer element with zero, records bounded post-scrub snapshots only while an arm_scrubbed_observations ScrubbedObservationGuard is alive, and empties undrained stores and disarms ARMED when ScrubbedObservationGuard drops.
/// Arrange: Subring128 IncompleteNttNative ring descriptor alongside built RingPolynomial, SignedPolynomial, and FiveModEight/IncompleteNttNative NttPolynomial fixtures across default-disarmed, armed-and-drained, and armed-then-dropped-without-drain phases.
/// Act: drop nonzero polynomials while default-disarmed, drop nonzero polynomials inside an armed ScrubbedObservationGuard scope and drain snapshots, then drop nonzero polynomials inside a second ScrubbedObservationGuard scope, drop that guard without draining, and drop further nonzero polynomials afterwards.
/// Assert: default-disarmed drains are empty, armed drains are non-empty (at least 5 slot buffers) with every recorded element equal to zero, and post-guard-drop drains are empty proving ScrubbedObservationGuard::drop both cleared undrained snapshots and disarmed ARMED.
#[test]
fn polynomial_drop_zeroizes_ring_signed_and_ntt_buffers() {
    // Arrange
    let native_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let disarmed_ring_poly =
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default());
    let disarmed_signed_poly =
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
    let disarmed_crt_ntt = build_ntt_polynomial(NttPolynomialOverrides::default());
    let disarmed_native_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(native_ring.clone()),
        polynomial: None,
    });
    let armed_ring_poly =
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default());
    let armed_signed_poly =
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
    let armed_crt_ntt = build_ntt_polynomial(NttPolynomialOverrides::default());
    let armed_native_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(native_ring.clone()),
        polynomial: None,
    });
    let abandoned_ring_poly =
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default());
    let abandoned_signed_poly =
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
    let abandoned_crt_ntt = build_ntt_polynomial(NttPolynomialOverrides::default());
    let abandoned_native_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(native_ring.clone()),
        polynomial: None,
    });
    let post_drop_ring_poly =
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default());
    let post_drop_signed_poly =
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default());
    let post_drop_crt_ntt = build_ntt_polynomial(NttPolynomialOverrides::default());
    let post_drop_native_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(native_ring),
        polynomial: None,
    });

    // Act
    drop((
        disarmed_ring_poly,
        disarmed_signed_poly,
        disarmed_crt_ntt,
        disarmed_native_ntt,
    ));
    let default_disarmed_u64 = take_scrubbed_u64_snapshots();
    let default_disarmed_i64 = take_scrubbed_i64_snapshots();
    let default_disarmed_slots = take_scrubbed_slot_snapshots();

    let guard = arm_scrubbed_observations();
    drop((
        armed_ring_poly,
        armed_signed_poly,
        armed_crt_ntt,
        armed_native_ntt,
    ));
    let u64_snaps = take_scrubbed_u64_snapshots();
    let i64_snaps = take_scrubbed_i64_snapshots();
    let slot_snaps = take_scrubbed_slot_snapshots();
    drop(guard);

    let abandoned_guard = arm_scrubbed_observations();
    drop((
        abandoned_ring_poly,
        abandoned_signed_poly,
        abandoned_crt_ntt,
        abandoned_native_ntt,
    ));
    drop(abandoned_guard);
    drop((
        post_drop_ring_poly,
        post_drop_signed_poly,
        post_drop_crt_ntt,
        post_drop_native_ntt,
    ));
    let post_guard_drop_u64 = take_scrubbed_u64_snapshots();
    let post_guard_drop_i64 = take_scrubbed_i64_snapshots();
    let post_guard_drop_slots = take_scrubbed_slot_snapshots();

    // Assert
    assert!(default_disarmed_u64.is_empty());
    assert!(default_disarmed_i64.is_empty());
    assert!(default_disarmed_slots.is_empty());
    assert!(!u64_snaps.is_empty());
    assert!(!i64_snaps.is_empty());
    assert!(slot_snaps.len() >= 5);
    assert!(
        u64_snaps
            .iter()
            .all(|buf| !buf.is_empty() && buf.iter().all(|&v| v == 0))
    );
    assert!(
        i64_snaps
            .iter()
            .all(|buf| !buf.is_empty() && buf.iter().all(|&v| v == 0))
    );
    assert!(
        slot_snaps
            .iter()
            .all(|buf| { !buf.is_empty() && buf.iter().all(|slot| slot.c0 == 0 && slot.c1 == 0) })
    );
    assert!(post_guard_drop_u64.is_empty());
    assert!(post_guard_drop_i64.is_empty());
    assert!(post_guard_drop_slots.is_empty());
} // polynomial_drop_zeroizes_ring_signed_and_ntt_buffers

/// Covers: CR-08@v2, CR-09@v2, E93@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display and Error::source on LatticeRingError format secret-free structural metadata across all 32 variants and expose callee sources intact.
/// Arrange: all 32 LatticeRingError variants including EndianBoundary(EndianBoundaryError) and SecretWrapper(SecretWrapperError).
/// Act: format every variant with Display and inspect Error::source.
/// Assert: every formatted message is non-empty and secret-free, and EndianBoundary and SecretWrapper downcast to their exact inner errors.
#[test]
fn lattice_ring_error_display_and_source_cover_all_thirty_two_variants() {
    // Arrange
    let inner_endian = EndianBoundaryError::UnalignedCoefficientBytes {
        element_bytes: 8,
        actual_bytes: 13,
    };
    let inner_secret = SecretWrapperError::ZeroDeclaredByteLength;
    let variants = [
        LatticeRingError::UnsupportedCyclotomicDegree { actual_degree: 64 },
        LatticeRingError::UnknownCyclotomicDegreeName {
            unrecognized_name: String::from("d64"),
        },
        LatticeRingError::ModulusOutOfBounds {
            min_modulus: MIN_PRIME_MODULUS,
            max_modulus: MAX_PRIME_MODULUS,
            actual_modulus: 2,
        },
        LatticeRingError::CompositeModulus { modulus: 15 },
        LatticeRingError::IncompatibleModulusSplitting {
            degree: CyclotomicDegree::Primary256,
            modulus: 17,
        },
        LatticeRingError::CrtDegreeMismatch {
            primary_degree: CyclotomicDegree::Primary256,
            auxiliary_degree: CyclotomicDegree::Subring128,
        },
        LatticeRingError::CrtSplittingNotFiveModEight {
            modulus: CT_MLWE_CAT3_NTT_P,
            actual_kind: ModulusSplittingKind::IncompleteNttNative,
        },
        LatticeRingError::DuplicateCrtPrimes {
            modulus: E77_SET2_P,
        },
        LatticeRingError::CoefficientCountMismatch {
            expected_count: 256,
            actual_count: 128,
        },
        LatticeRingError::ResidueExceedsModulus {
            index: 0,
            modulus: E77_SET2_P,
            actual_residue: E77_SET2_P,
        },
        LatticeRingError::SignedCoefficientMinOverflow { index: 1 },
        LatticeRingError::RingDescriptorMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            expected_modulus: E77_SET2_P,
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: E77_SET2_Q2,
        },
        LatticeRingError::CrtDescriptorMismatch {
            expected_primary: E77_SET2_P,
            expected_auxiliary: E77_SET2_Q2,
            actual_primary: E77_SET2_Q2,
            actual_auxiliary: E77_SET2_P,
        },
        LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Primary256,
            actual_degree: CyclotomicDegree::Subring128,
        },
        LatticeRingError::ScalarExceedsModulus {
            modulus: E77_SET2_P,
            actual_scalar: E77_SET2_P,
        },
        LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::Add,
            index: 2,
        },
        LatticeRingError::NormSquaredOverflow {
            polynomial_index: 0,
            coefficient_index: 3,
        },
        LatticeRingError::NormBoundExceeded {
            actual_linf: 9,
            max_linf: 8,
            actual_l2_squared: 81,
            max_l2_squared: 64,
        },
        LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: 256,
            actual_dimension: 0,
        },
        LatticeRingError::VectorLengthMismatch {
            lhs_len: 2,
            rhs_len: 3,
        },
        LatticeRingError::SubringDegreeInvalid {
            expected_degree: CyclotomicDegree::Primary256,
            actual_degree: CyclotomicDegree::Subring128,
        },
        LatticeRingError::RadixLimbCountOutOfBounds {
            min_limbs: 1,
            max_limbs: 3,
            actual_limbs: 4,
        },
        LatticeRingError::RadixDecompositionOutOfRange {
            index: 5,
            limb_count: 1,
        },
        LatticeRingError::RadixLimbValueOutOfBounds {
            limb_index: 0,
            coefficient_index: 6,
            min_value: -131_072,
            max_value: 131_071,
            actual_value: 131_072,
        },
        LatticeRingError::BitWidthOutOfBounds {
            min_bits: 12,
            max_bits: 62,
            actual_bits: 11,
        },
        LatticeRingError::PackedByteLengthMismatch {
            expected_bytes: 192,
            actual_bytes: 190,
        },
        LatticeRingError::BitPackedValueOutOfRange {
            index: 7,
            max_inclusive: 3_252,
            actual_value: 4_000,
        },
        LatticeRingError::SecretBoundOutOfBounds {
            min_bound: 1,
            max_bound: 100,
            actual_bound: 0,
        },
        LatticeRingError::SecretMaterialKindMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::IssuanceSecret,
        },
        LatticeRingError::SecretCoefficientOutOfBounds {
            polynomial_index: 1,
            coefficient_index: 4,
            max_abs_bound: 7,
        },
        LatticeRingError::EndianBoundary(inner_endian.clone()),
        LatticeRingError::SecretWrapper(inner_secret),
    ];

    // Act
    let rendered: Vec<String> = variants.iter().map(ToString::to_string).collect();

    // Assert
    assert!(rendered.iter().all(|msg| !msg.is_empty()));
    assert_eq!(rendered[30], inner_endian.to_string());
    assert_eq!(rendered[31], inner_secret.to_string());
    assert!(variants[..30].iter().all(|err| err.source().is_none()));
    assert_eq!(
        variants[30]
            .source()
            .and_then(|src| src.downcast_ref::<EndianBoundaryError>()),
        Some(&inner_endian)
    );
    assert_eq!(
        variants[31]
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&inner_secret)
    );
} // lattice_ring_error_display_and_source_cover_all_thirty_two_variants
