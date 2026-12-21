//! Unit tests proving [`super::LatticeRingEngine::new`], `R_p` residue and automorphism algebra, and exact signed
//! `Z[X]/(X^d + 1)` integer ring branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    CyclotomicDegree, E77_SET2_P, E77_SET2_Q2, LatticeRingError, RING_DEGREE_ZKP,
    SignedRingOperation,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};
use super::mock_ops::{
    CenterLiftParamsOverrides, CenterLiftPayloadOverrides, EmbedSignedParamsOverrides,
    EmbedSignedPayloadOverrides, LatticeRingEngineConstructorParamsOverrides,
    RingAddModParamsOverrides, RingAddModPayloadOverrides,
    RingConjugateAutomorphismParamsOverrides, RingConjugateAutomorphismPayloadOverrides,
    RingNegModParamsOverrides, RingNegModPayloadOverrides, RingScaleModParamsOverrides,
    RingScaleModPayloadOverrides, RingSubModParamsOverrides, RingSubModPayloadOverrides,
    SignedAddParamsOverrides, SignedAddPayloadOverrides, SignedConjugateParamsOverrides,
    SignedConjugatePayloadOverrides, SignedNegacyclicMulParamsOverrides,
    SignedNegacyclicMulPayloadOverrides, SignedSubParamsOverrides, SignedSubPayloadOverrides,
    build_center_lift_params, build_center_lift_payload, build_embed_signed_params,
    build_embed_signed_payload, build_lattice_ring_engine, build_ring_add_mod_params,
    build_ring_add_mod_payload, build_ring_conjugate_automorphism_params,
    build_ring_conjugate_automorphism_payload, build_ring_neg_mod_params,
    build_ring_neg_mod_payload, build_ring_scale_mod_params, build_ring_scale_mod_payload,
    build_ring_sub_mod_params, build_ring_sub_mod_payload, build_signed_add_params,
    build_signed_add_payload, build_signed_conjugate_params, build_signed_conjugate_payload,
    build_signed_negacyclic_mul_params, build_signed_negacyclic_mul_payload,
    build_signed_sub_params, build_signed_sub_payload,
};

/// Covers: CR-08@v2, E93@v2, BRANCH-ENGINE-NEW, BRANCH-ADD-MOD-RING-MISMATCH, BRANCH-ADD-MOD-SUCCESS
/// Contract: LatticeRingEngine::add_mod refuses mismatched operand rings (checking lhs then rhs) and computes (a + b) mod p on matching rings.
/// Arrange: Subring128 ring (p = 3253), mismatched ring (q_2 = 660061), and operands with wrap-around [3250, 10, 0, ...] + [10, 20, 0, ...].
/// Act: invoke add_mod with mismatched lhs, mismatched rhs, and matching operands.
/// Assert: both mismatches return RingDescriptorMismatch and matching operands yield [7, 30, 0, ...].
#[test]
fn add_mod_enforces_ring_matching_and_computes_modular_sum() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let mut a_coeffs = vec![0_u64; RING_DEGREE_ZKP];
    a_coeffs[0] = 3_250;
    a_coeffs[1] = 10;
    let mut b_coeffs = vec![0_u64; RING_DEGREE_ZKP];
    b_coeffs[0] = 10;
    b_coeffs[1] = 20;
    let lhs = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(a_coeffs),
    });
    let rhs = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(b_coeffs),
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });

    // Act
    let lhs_err = engine.add_mod(
        build_ring_add_mod_params(RingAddModParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_add_mod_payload(&wrong_poly, &rhs, RingAddModPayloadOverrides),
    );
    let rhs_err = engine.add_mod(
        build_ring_add_mod_params(RingAddModParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_add_mod_payload(&lhs, &wrong_poly, RingAddModPayloadOverrides),
    );
    let ok = engine
        .add_mod(
            build_ring_add_mod_params(RingAddModParamsOverrides { ring: Some(ring) }),
            build_ring_add_mod_payload(&lhs, &rhs, RingAddModPayloadOverrides),
        )
        .expect("matching rings add cleanly");

    // Assert
    let expected_err = Err(LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        expected_modulus: E77_SET2_P,
        actual_degree: CyclotomicDegree::Subring128,
        actual_modulus: E77_SET2_Q2,
    });
    assert_eq!(lhs_err, expected_err);
    assert_eq!(rhs_err, expected_err);
    assert_eq!(ok.sum.coefficients()[0], 7);
    assert_eq!(ok.sum.coefficients()[1], 30);
    assert_eq!(ok.sum.coefficients()[2], 0);
} // add_mod_enforces_ring_matching_and_computes_modular_sum

/// Covers: CR-08@v2, E93@v2, BRANCH-SUB-MOD-RING-MISMATCH, BRANCH-SUB-MOD-SUCCESS, BRANCH-NEG-MOD-RING-MISMATCH, BRANCH-NEG-MOD-SUCCESS
/// Contract: sub_mod and neg_mod refuse mismatched rings and compute constant-time (a + p - b) mod p and (-a) mod p preserving 0 -> 0.
/// Arrange: Subring128 ring (p = 3253), mismatched ring (q_2 = 660061), lhs [5, 100, 0, ...], and rhs [12, 40, 0, ...].
/// Act: invoke sub_mod and neg_mod on mismatched and matching rings.
/// Assert: mismatches return RingDescriptorMismatch, sub_mod yields [3246, 60, 0, ...], and neg_mod yields [3248, 3153, 0, ...].
#[test]
fn sub_mod_and_neg_mod_enforce_ring_matching_and_wrap_underflow() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let mut a_coeffs = vec![0_u64; RING_DEGREE_ZKP];
    a_coeffs[0] = 5;
    a_coeffs[1] = 100;
    let mut b_coeffs = vec![0_u64; RING_DEGREE_ZKP];
    b_coeffs[0] = 12;
    b_coeffs[1] = 40;
    let lhs = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(a_coeffs),
    });
    let rhs = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(b_coeffs),
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });

    // Act
    let sub_err = engine.sub_mod(
        build_ring_sub_mod_params(RingSubModParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_sub_mod_payload(&lhs, &wrong_poly, RingSubModPayloadOverrides),
    );
    let neg_err = engine.neg_mod(
        build_ring_neg_mod_params(RingNegModParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_neg_mod_payload(&wrong_poly, RingNegModPayloadOverrides),
    );
    let diff = engine
        .sub_mod(
            build_ring_sub_mod_params(RingSubModParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ring_sub_mod_payload(&lhs, &rhs, RingSubModPayloadOverrides),
        )
        .expect("sub_mod succeeds");
    let negated = engine
        .neg_mod(
            build_ring_neg_mod_params(RingNegModParamsOverrides { ring: Some(ring) }),
            build_ring_neg_mod_payload(&lhs, RingNegModPayloadOverrides),
        )
        .expect("neg_mod succeeds");

    // Assert
    let expected_err = LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        expected_modulus: E77_SET2_P,
        actual_degree: CyclotomicDegree::Subring128,
        actual_modulus: E77_SET2_Q2,
    };
    assert_eq!(sub_err, Err(expected_err.clone()));
    assert_eq!(neg_err, Err(expected_err));
    assert_eq!(diff.difference.coefficients()[0], 3_246);
    assert_eq!(diff.difference.coefficients()[1], 60);
    assert_eq!(diff.difference.coefficients()[2], 0);
    assert_eq!(negated.negated.coefficients()[0], 3_248);
    assert_eq!(negated.negated.coefficients()[1], 3_153);
    assert_eq!(negated.negated.coefficients()[2], 0);
} // sub_mod_and_neg_mod_enforce_ring_matching_and_wrap_underflow

/// Covers: CR-08@v2, E93@v2, BRANCH-SCALE-MOD-RING-MISMATCH, BRANCH-SCALE-MOD-SCALAR-EXCEEDS-MODULUS, BRANCH-SCALE-MOD-SUCCESS
/// Contract: scale_mod checks ring descriptor ahead of scalar < p and reduces products modulo p via Barrett reduction.
/// Arrange: Subring128 ring (p = 3253), mismatched polynomial (q_2 = 660061), scalar = 3253 (out of bounds), and valid scalar = 1000 over [4, 7, 0, ...].
/// Act: invoke scale_mod with mismatched ring (and out-of-bounds scalar), matching ring with scalar 3253, and matching ring with scalar 1000.
/// Assert: ring mismatch takes precedence over scalar error, scalar 3253 returns ScalarExceedsModulus, and scalar 1000 yields [747, 494, 0, ...].
#[test]
fn scale_mod_checks_ring_then_scalar_bound_and_reduces_products() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let mut coeffs = vec![0_u64; RING_DEGREE_ZKP];
    coeffs[0] = 4;
    coeffs[1] = 7;
    let poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(coeffs),
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });

    // Act
    let ring_err = engine.scale_mod(
        build_ring_scale_mod_params(RingScaleModParamsOverrides {
            ring: Some(ring.clone()),
            scalar: Some(E77_SET2_P),
        }),
        build_ring_scale_mod_payload(&wrong_poly, RingScaleModPayloadOverrides),
    );
    let scalar_err = engine.scale_mod(
        build_ring_scale_mod_params(RingScaleModParamsOverrides {
            ring: Some(ring.clone()),
            scalar: Some(E77_SET2_P),
        }),
        build_ring_scale_mod_payload(&poly, RingScaleModPayloadOverrides),
    );
    let ok = engine
        .scale_mod(
            build_ring_scale_mod_params(RingScaleModParamsOverrides {
                ring: Some(ring),
                scalar: Some(1_000),
            }),
            build_ring_scale_mod_payload(&poly, RingScaleModPayloadOverrides),
        )
        .expect("valid scalar succeeds");

    // Assert
    assert_eq!(
        ring_err,
        Err(LatticeRingError::RingDescriptorMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: E77_SET2_P,
            actual_degree: CyclotomicDegree::Subring128,
            actual_modulus: E77_SET2_Q2,
        })
    );
    assert_eq!(
        scalar_err,
        Err(LatticeRingError::ScalarExceedsModulus {
            modulus: E77_SET2_P,
            actual_scalar: E77_SET2_P,
        })
    );
    assert_eq!(ok.scaled.coefficients()[0], 747);
    assert_eq!(ok.scaled.coefficients()[1], 494);
    assert_eq!(ok.scaled.coefficients()[2], 0);
} // scale_mod_checks_ring_then_scalar_bound_and_reduces_products

/// Covers: CR-08@v2, E93@v2, BRANCH-CONJUGATE-RING-MISMATCH, BRANCH-CONJUGATE-SUCCESS, BRANCH-EMBED-SIGNED-DEGREE-MISMATCH, BRANCH-EMBED-SIGNED-SUCCESS, BRANCH-CENTER-LIFT-RING-MISMATCH, BRANCH-CENTER-LIFT-SUCCESS
/// Contract: conjugate_automorphism evaluates σ_{-1}(X) = -X^{d-1}, embed_signed reduces signed polynomials mod p, and center_lift maps [0, p) into [-(p - 1)/2, (p - 1)/2].
/// Arrange: Subring128 ring (p = 3253), mismatched ring (q_2 = 660061), mismatched Primary256 signed polynomial, and signed [-1626, 1626, 0, ..., -5].
/// Act: test ring/degree mismatches and valid calls across conjugate_automorphism, embed_signed, and center_lift.
/// Assert: mismatches return typed errors, embed_signed -> center_lift round-trips [-1626, 1626, ..., -5], and conjugate_automorphism places (p - c_{d-i}) mod p at index i.
#[test]
fn conjugate_embed_signed_and_center_lift_satisfy_ring_contracts() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let wrong_ring_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });
    let wrong_deg_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut s_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    s_coeffs[0] = -1_626;
    s_coeffs[1] = 1_626;
    s_coeffs[127] = -5;
    let signed_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(s_coeffs),
    });

    // Act
    let conj_err = engine.conjugate_automorphism(
        build_ring_conjugate_automorphism_params(RingConjugateAutomorphismParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_conjugate_automorphism_payload(
            &wrong_ring_poly,
            RingConjugateAutomorphismPayloadOverrides,
        ),
    );
    let embed_err = engine.embed_signed(
        build_embed_signed_params(EmbedSignedParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_embed_signed_payload(&wrong_deg_signed, EmbedSignedPayloadOverrides),
    );
    let lift_err = engine.center_lift(
        build_center_lift_params(CenterLiftParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_center_lift_payload(&wrong_ring_poly, CenterLiftPayloadOverrides),
    );
    let embedded = engine
        .embed_signed(
            build_embed_signed_params(EmbedSignedParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_embed_signed_payload(&signed_poly, EmbedSignedPayloadOverrides),
        )
        .expect("embed_signed succeeds")
        .polynomial;
    let conjugated = engine
        .conjugate_automorphism(
            build_ring_conjugate_automorphism_params(RingConjugateAutomorphismParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ring_conjugate_automorphism_payload(
                &embedded,
                RingConjugateAutomorphismPayloadOverrides,
            ),
        )
        .expect("conjugate_automorphism succeeds")
        .conjugated;
    let lifted = engine
        .center_lift(
            build_center_lift_params(CenterLiftParamsOverrides { ring: Some(ring) }),
            build_center_lift_payload(&embedded, CenterLiftPayloadOverrides),
        )
        .expect("center_lift succeeds")
        .centered;

    // Assert
    let expected_ring_err = LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        expected_modulus: E77_SET2_P,
        actual_degree: CyclotomicDegree::Subring128,
        actual_modulus: E77_SET2_Q2,
    };
    assert_eq!(conj_err, Err(expected_ring_err.clone()));
    assert_eq!(lift_err, Err(expected_ring_err));
    assert_eq!(
        embed_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(embedded.coefficients()[0], 1_627);
    assert_eq!(embedded.coefficients()[1], 1_626);
    assert_eq!(embedded.coefficients()[127], 3_248);
    assert_eq!(conjugated.coefficients()[0], 1_627);
    assert_eq!(conjugated.coefficients()[1], 5);
    assert_eq!(conjugated.coefficients()[127], 1_627);
    assert_eq!(lifted, signed_poly);
} // conjugate_embed_signed_and_center_lift_satisfy_ring_contracts

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-ADD-DEGREE-MISMATCH, BRANCH-SIGNED-ADD-OVERFLOW, BRANCH-SIGNED-ADD-SUCCESS, BRANCH-SIGNED-SUB-DEGREE-MISMATCH, BRANCH-SIGNED-SUB-OVERFLOW, BRANCH-SIGNED-SUB-SUCCESS
/// Contract: signed_add and signed_sub enforce degree matching, halt at the lowest index overflowing (-i64::MAX)..=i64::MAX, and compute exact sums/differences.
/// Arrange: Subring128 signed polynomials with overflows at indices 2 and 6, valid Subring128 polynomials, and mismatched Primary256 polynomial.
/// Act: invoke signed_add and signed_sub across degree-mismatch, overflow, and valid inputs.
/// Assert: degree mismatches return DegreeMismatch, overflows report lowest index 2 with Add/Sub, and valid calls return exact values.
#[test]
fn signed_add_and_signed_sub_enforce_degrees_lowest_overflow_and_exact_results() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut ovf_a_coeffs = vec![10_i64; RING_DEGREE_ZKP];
    ovf_a_coeffs[2] = -i64::MAX;
    ovf_a_coeffs[6] = i64::MAX;
    let mut ovf_b_coeffs = vec![5_i64; RING_DEGREE_ZKP];
    ovf_b_coeffs[2] = -1; // -i64::MAX + (-1) == i64::MIN -> must overflow!
    ovf_b_coeffs[6] = 10;
    let ovf_a = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ovf_a_coeffs),
    });
    let ovf_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ovf_b_coeffs),
    });
    let mut sub_b_coeffs = vec![5_i64; RING_DEGREE_ZKP];
    sub_b_coeffs[2] = 1; // -i64::MAX - 1 == i64::MIN -> must overflow!
    sub_b_coeffs[6] = -10;
    let sub_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(sub_b_coeffs),
    });
    let valid_lhs = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![15_i64; RING_DEGREE_ZKP]),
    });
    let valid_rhs = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![-4_i64; RING_DEGREE_ZKP]),
    });

    // Act
    let add_deg_err = engine.signed_add(
        build_signed_add_params(SignedAddParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_add_payload(&valid_lhs, &wrong_deg, SignedAddPayloadOverrides),
    );
    let sub_deg_err = engine.signed_sub(
        build_signed_sub_params(SignedSubParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_sub_payload(&wrong_deg, &valid_rhs, SignedSubPayloadOverrides),
    );
    let add_ovf_err = engine.signed_add(
        build_signed_add_params(SignedAddParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_add_payload(&ovf_a, &ovf_b, SignedAddPayloadOverrides),
    );
    let sub_ovf_err = engine.signed_sub(
        build_signed_sub_params(SignedSubParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_sub_payload(&ovf_a, &sub_b, SignedSubPayloadOverrides),
    );
    let add_ok = engine
        .signed_add(
            build_signed_add_params(SignedAddParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_add_payload(&valid_lhs, &valid_rhs, SignedAddPayloadOverrides),
        )
        .expect("valid signed_add succeeds");
    let sub_ok = engine
        .signed_sub(
            build_signed_sub_params(SignedSubParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_sub_payload(&valid_lhs, &valid_rhs, SignedSubPayloadOverrides),
        )
        .expect("valid signed_sub succeeds");

    // Assert
    let deg_err = LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    };
    assert_eq!(add_deg_err, Err(deg_err.clone()));
    assert_eq!(sub_deg_err, Err(deg_err));
    assert_eq!(
        add_ovf_err,
        Err(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::Add,
            index: 2,
        })
    );
    assert_eq!(
        sub_ovf_err,
        Err(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::Sub,
            index: 2,
        })
    );
    assert_eq!(add_ok.sum.coefficients()[0], 11);
    assert_eq!(sub_ok.difference.coefficients()[0], 19);
} // signed_add_and_signed_sub_enforce_degrees_lowest_overflow_and_exact_results

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-CONJUGATE-DEGREE-MISMATCH, BRANCH-SIGNED-CONJUGATE-SUCCESS, BRANCH-SIGNED-MUL-DEGREE-MISMATCH, BRANCH-SIGNED-MUL-OVERFLOW@v2, BRANCH-SIGNED-MUL-SUCCESS@v2
/// Contract: signed_conjugate evaluates σ_{-1} over Z[X]/(X^d + 1) and signed_negacyclic_mul computes exact negacyclic products while halting at lowest overflowing output index.
/// Arrange: Subring128 polynomials (3 - 2*X + 5*X^127) and (4 + X), overflowing i64 convolution pair at output index 1, and mismatched Primary256 polynomial.
/// Act: invoke signed_conjugate and signed_negacyclic_mul on mismatched, overflowing, and valid inputs.
/// Assert: degree mismatches fail, overflow reports output index 1, conjugate yields [3, -5, 0, ..., 2], and negacyclic product yields [7, -5, -2, 0, ..., 20].
#[test]
fn signed_conjugate_and_signed_negacyclic_mul_enforce_contracts() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut a_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    a_coeffs[0] = 3;
    a_coeffs[1] = -2;
    a_coeffs[127] = 5;
    let mut b_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    b_coeffs[0] = 4;
    b_coeffs[1] = 1;
    let lhs = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(a_coeffs),
    });
    let rhs = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(b_coeffs),
    });

    let mut big_a_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    big_a_coeffs[0] = 1;
    big_a_coeffs[1] = i64::MAX;
    let mut big_b_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    big_b_coeffs[0] = 2; // output index 0 is 2, output index 1 is 2 * i64::MAX -> overflows i64!
    big_b_coeffs[1] = 2;
    let big_a = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(big_a_coeffs),
    });
    let big_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(big_b_coeffs),
    });

    // Act
    let conj_deg_err = engine.signed_conjugate(
        build_signed_conjugate_params(SignedConjugateParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_conjugate_payload(&wrong_deg, SignedConjugatePayloadOverrides),
    );
    let mul_deg_err = engine.signed_negacyclic_mul(
        build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_mul_payload(&lhs, &wrong_deg, SignedNegacyclicMulPayloadOverrides),
    );
    let mul_ovf_err = engine.signed_negacyclic_mul(
        build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_mul_payload(&big_a, &big_b, SignedNegacyclicMulPayloadOverrides),
    );
    let conj_ok = engine
        .signed_conjugate(
            build_signed_conjugate_params(SignedConjugateParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_conjugate_payload(&lhs, SignedConjugatePayloadOverrides),
        )
        .expect("signed_conjugate succeeds");
    let mul_ok = engine
        .signed_negacyclic_mul(
            build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_negacyclic_mul_payload(&lhs, &rhs, SignedNegacyclicMulPayloadOverrides),
        )
        .expect("signed_negacyclic_mul succeeds");

    // Assert
    let expected_deg_err = LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    };
    assert_eq!(conj_deg_err, Err(expected_deg_err.clone()));
    assert_eq!(mul_deg_err, Err(expected_deg_err));
    assert_eq!(
        mul_ovf_err,
        Err(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::NegacyclicMul,
            index: 1,
        })
    );
    assert_eq!(conj_ok.conjugated.coefficients()[0], 3);
    assert_eq!(conj_ok.conjugated.coefficients()[1], -5);
    assert_eq!(conj_ok.conjugated.coefficients()[127], 2);
    // (3 - 2X + 5X^127)(4 + X) = 12 + 3X - 8X - 2X^2 + 20X^127 + 5X^128 = 7 - 5X - 2X^2 + 20X^127
    assert_eq!(mul_ok.product.coefficients()[0], 7);
    assert_eq!(mul_ok.product.coefficients()[1], -5);
    assert_eq!(mul_ok.product.coefficients()[2], -2);
    assert_eq!(mul_ok.product.coefficients()[127], 20);
} // signed_conjugate_and_signed_negacyclic_mul_enforce_contracts
