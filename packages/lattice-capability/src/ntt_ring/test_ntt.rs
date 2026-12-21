//! Unit tests proving incomplete negacyclic NTT/INTT (`IncompleteNttNative` and `4`-prime CRT `FiveModEight`),
//! NTT addition, quadratic-slot multiplication (including automatic CRT bound re-centering), module inner products,
//! and `multiply_polynomials` branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET1_Q, E77_SET2_P, LatticeRingError,
    MAX_MODULE_DIMENSION, NTT_QUADRATIC_SLOTS_D128, NTT_QUADRATIC_SLOTS_D256, RING_DEGREE_PRIMARY,
    RING_DEGREE_ZKP,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    NttPolynomialOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, build_ntt_polynomial, build_prime_ring_descriptor,
    build_ring_polynomial,
};
use super::mock_ntt_crt::{
    NttAddParamsOverrides, NttAddPayloadOverrides, NttForwardParamsOverrides,
    NttForwardPayloadOverrides, NttInnerProductParamsOverrides, NttInnerProductPayloadOverrides,
    NttInverseParamsOverrides, NttInversePayloadOverrides, NttPointwiseMulParamsOverrides,
    NttPointwiseMulPayloadOverrides, RingMultiplyParamsOverrides, RingMultiplyPayloadOverrides,
    build_ntt_add_params, build_ntt_add_payload, build_ntt_forward_params,
    build_ntt_forward_payload, build_ntt_inner_product_params, build_ntt_inner_product_payload,
    build_ntt_inverse_params, build_ntt_inverse_payload, build_ntt_pointwise_mul_params,
    build_ntt_pointwise_mul_payload, build_ring_multiply_params, build_ring_multiply_payload,
};
use super::mock_ops::{
    LatticeRingEngineConstructorParamsOverrides, RingAddModParamsOverrides,
    RingAddModPayloadOverrides, build_lattice_ring_engine, build_ring_add_mod_params,
    build_ring_add_mod_payload,
};

/// Covers: CR-08@v2, E93@v2, BRANCH-NTT-FORWARD-RING-MISMATCH, BRANCH-NTT-FORWARD-NATIVE, BRANCH-NTT-FORWARD-CRT-FIVE-MOD-EIGHT, BRANCH-NTT-INVERSE-RING-MISMATCH, BRANCH-NTT-INVERSE-NATIVE, BRANCH-NTT-INVERSE-CRT-FIVE-MOD-EIGHT
/// Contract: ntt_forward and ntt_inverse refuse mismatched rings and round-trip both IncompleteNttNative (64/128 slots) and FiveModEight CRT-lifted polynomials.
/// Arrange: Subring128 IncompleteNttNative ring (CT_MLWE_CAT3_NTT_P), Primary256 FiveModEight ring (E77_SET1_Q), and mismatched E77_SET2_P ring.
/// Act: evaluate ntt_forward and ntt_inverse across mismatched rings and valid native and CRT-lifted polynomials.
/// Assert: mismatches return RingDescriptorMismatch, slot counts equal 64 and 128, and ntt_inverse(ntt_forward(p)) == p on both paths.
#[test]
fn ntt_forward_and_ntt_inverse_round_trip_native_and_five_mod_eight_rings() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let native_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let five_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET1_Q),
    });
    let wrong_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let native_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(native_ring.clone()),
        coefficients: None,
    });
    let five_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(five_ring.clone()),
        coefficients: None,
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(wrong_ring.clone()),
        coefficients: None,
    });
    let wrong_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(wrong_ring),
        polynomial: None,
    });

    // Act
    let fwd_err = engine.ntt_forward(
        build_ntt_forward_params(NttForwardParamsOverrides {
            ring: Some(native_ring.clone()),
        }),
        build_ntt_forward_payload(&wrong_poly, NttForwardPayloadOverrides),
    );
    let inv_err = engine.ntt_inverse(
        build_ntt_inverse_params(NttInverseParamsOverrides {
            ring: Some(native_ring.clone()),
        }),
        build_ntt_inverse_payload(&wrong_ntt, NttInversePayloadOverrides),
    );
    let native_ntt = engine
        .ntt_forward(
            build_ntt_forward_params(NttForwardParamsOverrides {
                ring: Some(native_ring.clone()),
            }),
            build_ntt_forward_payload(&native_poly, NttForwardPayloadOverrides),
        )
        .expect("native forward NTT succeeds")
        .ntt_polynomial;
    let native_rt = engine
        .ntt_inverse(
            build_ntt_inverse_params(NttInverseParamsOverrides {
                ring: Some(native_ring.clone()),
            }),
            build_ntt_inverse_payload(&native_ntt, NttInversePayloadOverrides),
        )
        .expect("native inverse NTT succeeds")
        .polynomial;
    let five_ntt = engine
        .ntt_forward(
            build_ntt_forward_params(NttForwardParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_forward_payload(&five_poly, NttForwardPayloadOverrides),
        )
        .expect("FiveModEight CRT forward NTT succeeds")
        .ntt_polynomial;
    let five_rt = engine
        .ntt_inverse(
            build_ntt_inverse_params(NttInverseParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_inverse_payload(&five_ntt, NttInversePayloadOverrides),
        )
        .expect("FiveModEight CRT inverse NTT succeeds")
        .polynomial;

    // Assert
    let expected_err = LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        expected_modulus: CT_MLWE_CAT3_NTT_P,
        actual_degree: CyclotomicDegree::Subring128,
        actual_modulus: E77_SET2_P,
    };
    assert_eq!(fwd_err, Err(expected_err.clone()));
    assert_eq!(inv_err, Err(expected_err));
    assert_eq!(native_ntt.ring(), &native_ring);
    assert_eq!(native_ntt.degree(), CyclotomicDegree::Subring128);
    assert_eq!(native_ntt.slot_count(), NTT_QUADRATIC_SLOTS_D128);
    assert_eq!(five_ntt.ring(), &five_ring);
    assert_eq!(five_ntt.degree(), CyclotomicDegree::Primary256);
    assert_eq!(five_ntt.slot_count(), NTT_QUADRATIC_SLOTS_D256);
    assert_eq!(native_rt, native_poly);
    assert_eq!(five_rt, five_poly);
} // ntt_forward_and_ntt_inverse_round_trip_native_and_five_mod_eight_rings

/// Covers: CR-08@v2, E93@v2, BRANCH-NTT-ADD-RING-MISMATCH, BRANCH-NTT-ADD-SUCCESS, BRANCH-NTT-MUL-RING-MISMATCH, BRANCH-NTT-MUL-SUCCESS
/// Contract: ntt_add and ntt_pointwise_mul refuse mismatched rings and preserve ring homomorphisms, re-centering chained FiveModEight CRT products automatically when tracked bounds exceed the 4-prime CRT half-modulus.
/// Arrange: Primary256 FiveModEight ring E77_SET1_Q with maximal centered residues (E77_SET1_Q - 1) / 2 alongside mismatched ring E77_SET2_P.
/// Act: evaluate ntt_add and ntt_pointwise_mul on mismatched and matching operands, chaining three NTT squarings to p^8 before inverting.
/// Assert: mismatches return RingDescriptorMismatch, inverted ntt_add equals add_mod, and inverted 3-squaring p^8 NTT product equals sequential multiply_polynomials.
#[test]
fn ntt_add_and_ntt_pointwise_mul_preserve_homomorphism_and_recenter_chained_crt_bounds() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let five_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET1_Q),
    });
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_P),
    });
    let half_q = (E77_SET1_Q - 1) / 2;
    let dense_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(five_ring.clone()),
        coefficients: Some(vec![half_q; RING_DEGREE_PRIMARY]),
    });
    let dense_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(five_ring.clone()),
        polynomial: Some(dense_poly.clone()),
    });
    let wrong_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(other_ring),
        polynomial: None,
    });

    // Act
    let add_err = engine.ntt_add(
        build_ntt_add_params(NttAddParamsOverrides {
            ring: Some(five_ring.clone()),
        }),
        build_ntt_add_payload(&dense_ntt, &wrong_ntt, NttAddPayloadOverrides),
    );
    let mul_err = engine.ntt_pointwise_mul(
        build_ntt_pointwise_mul_params(NttPointwiseMulParamsOverrides {
            ring: Some(five_ring.clone()),
        }),
        build_ntt_pointwise_mul_payload(&wrong_ntt, &dense_ntt, NttPointwiseMulPayloadOverrides),
    );

    let sum_ntt = engine
        .ntt_add(
            build_ntt_add_params(NttAddParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_add_payload(&dense_ntt, &dense_ntt, NttAddPayloadOverrides),
        )
        .expect("ntt_add succeeds")
        .sum;
    let sum_inv = engine
        .ntt_inverse(
            build_ntt_inverse_params(NttInverseParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_inverse_payload(&sum_ntt, NttInversePayloadOverrides),
        )
        .expect("ntt_inverse succeeds")
        .polynomial;
    let direct_sum = engine
        .add_mod(
            build_ring_add_mod_params(RingAddModParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ring_add_mod_payload(&dense_poly, &dense_poly, RingAddModPayloadOverrides),
        )
        .expect("add_mod succeeds")
        .sum;

    // Chain squaring 3 times in NTT domain: p^2 (bound ~2^78), p^4 (bound ~2^164), p^8 (bound ~2^336 > 2^240 -> forces automatic CRT re-centering!)
    let ntt_p2 = engine
        .ntt_pointwise_mul(
            build_ntt_pointwise_mul_params(NttPointwiseMulParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_pointwise_mul_payload(
                &dense_ntt,
                &dense_ntt,
                NttPointwiseMulPayloadOverrides,
            ),
        )
        .expect("p^2 succeeds")
        .product;
    let ntt_p4 = engine
        .ntt_pointwise_mul(
            build_ntt_pointwise_mul_params(NttPointwiseMulParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_pointwise_mul_payload(&ntt_p2, &ntt_p2, NttPointwiseMulPayloadOverrides),
        )
        .expect("p^4 succeeds")
        .product;
    let ntt_p8 = engine
        .ntt_pointwise_mul(
            build_ntt_pointwise_mul_params(NttPointwiseMulParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_pointwise_mul_payload(&ntt_p4, &ntt_p4, NttPointwiseMulPayloadOverrides),
        )
        .expect("p^8 re-centers and succeeds")
        .product;
    let poly_p8_from_ntt = engine
        .ntt_inverse(
            build_ntt_inverse_params(NttInverseParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ntt_inverse_payload(&ntt_p8, NttInversePayloadOverrides),
        )
        .expect("p^8 inverse succeeds")
        .polynomial;

    let poly_p2 = engine
        .multiply_polynomials(
            build_ring_multiply_params(RingMultiplyParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ring_multiply_payload(&dense_poly, &dense_poly, RingMultiplyPayloadOverrides),
        )
        .expect("direct p^2")
        .product;
    let poly_p4 = engine
        .multiply_polynomials(
            build_ring_multiply_params(RingMultiplyParamsOverrides {
                ring: Some(five_ring.clone()),
            }),
            build_ring_multiply_payload(&poly_p2, &poly_p2, RingMultiplyPayloadOverrides),
        )
        .expect("direct p^4")
        .product;
    let poly_p8_direct = engine
        .multiply_polynomials(
            build_ring_multiply_params(RingMultiplyParamsOverrides {
                ring: Some(five_ring),
            }),
            build_ring_multiply_payload(&poly_p4, &poly_p4, RingMultiplyPayloadOverrides),
        )
        .expect("direct p^8")
        .product;

    // Assert
    let expected_err = LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Primary256,
        expected_modulus: E77_SET1_Q,
        actual_degree: CyclotomicDegree::Primary256,
        actual_modulus: E77_SET2_P,
    };
    assert_eq!(add_err, Err(expected_err.clone()));
    assert_eq!(mul_err, Err(expected_err));
    assert_eq!(sum_inv, direct_sum);
    assert_eq!(poly_p8_from_ntt, poly_p8_direct);
} // ntt_add_and_ntt_pointwise_mul_preserve_homomorphism_and_recenter_chained_crt_bounds

/// Covers: CR-08@v2, E93@v2, BRANCH-NTT-INNER-PRODUCT-DIMENSION-OUT-OF-BOUNDS, BRANCH-NTT-INNER-PRODUCT-LENGTH-MISMATCH, BRANCH-NTT-INNER-PRODUCT-RING-MISMATCH, BRANCH-NTT-INNER-PRODUCT-SUCCESS, BRANCH-MULTIPLY-POLY-RING-MISMATCH, BRANCH-MULTIPLY-POLY-SUCCESS
/// Contract: ntt_inner_product enforces 1..=MAX_MODULE_DIMENSION, equal slice lengths, and ring matching (halting at lowest mismatch), and matches ∑_j multiply_polynomials(lhs[j], rhs[j]).
/// Arrange: Subring128 rings (CT_MLWE_CAT3_NTT_P and E77_SET2_P), empty/257-length slices, unequal slices, mismatched element at index 1, and valid 2-element inner product.
/// Act: invoke ntt_inner_product and multiply_polynomials across all refusal and valid cases.
/// Assert: each refusal returns its exact typed error and ntt_inverse(inner_product) equals add_mod(multiply_polynomials(a0, b0), multiply_polynomials(a1, b1)).
#[test]
fn ntt_inner_product_and_multiply_polynomials_enforce_bounds_and_match_direct_sum_of_products() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let wrong_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let mut a0_c = vec![0_u64; RING_DEGREE_ZKP];
    a0_c[0] = 3;
    a0_c[1] = 5;
    let mut b0_c = vec![0_u64; RING_DEGREE_ZKP];
    b0_c[0] = 7;
    b0_c[127] = 2;
    let mut a1_c = vec![0_u64; RING_DEGREE_ZKP];
    a1_c[0] = 11;
    let mut b1_c = vec![0_u64; RING_DEGREE_ZKP];
    b1_c[1] = 4;
    let a0 = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(a0_c),
    });
    let b0 = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(b0_c),
    });
    let a1 = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(a1_c),
    });
    let b1 = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(b1_c),
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(wrong_ring.clone()),
        coefficients: None,
    });
    let a0_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(ring.clone()),
        polynomial: Some(a0.clone()),
    });
    let b0_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(ring.clone()),
        polynomial: Some(b0.clone()),
    });
    let a1_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(ring.clone()),
        polynomial: Some(a1.clone()),
    });
    let b1_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(ring.clone()),
        polynomial: Some(b1.clone()),
    });
    let wrong_ntt = build_ntt_polynomial(NttPolynomialOverrides {
        ring: Some(wrong_ring),
        polynomial: None,
    });
    let over_max_vec = vec![a0_ntt.clone(); MAX_MODULE_DIMENSION + 1];

    // Act
    let empty_err = engine.ntt_inner_product(
        build_ntt_inner_product_params(NttInnerProductParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ntt_inner_product_payload(&[], &[], NttInnerProductPayloadOverrides),
    );
    let over_err = engine.ntt_inner_product(
        build_ntt_inner_product_params(NttInnerProductParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ntt_inner_product_payload(
            &over_max_vec,
            &over_max_vec,
            NttInnerProductPayloadOverrides,
        ),
    );
    let len_err = engine.ntt_inner_product(
        build_ntt_inner_product_params(NttInnerProductParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ntt_inner_product_payload(
            &[a0_ntt.clone(), a1_ntt.clone()],
            std::slice::from_ref(&b0_ntt),
            NttInnerProductPayloadOverrides,
        ),
    );
    let ring_err = engine.ntt_inner_product(
        build_ntt_inner_product_params(NttInnerProductParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ntt_inner_product_payload(
            &[a0_ntt.clone(), a1_ntt.clone()],
            &[b0_ntt.clone(), wrong_ntt],
            NttInnerProductPayloadOverrides,
        ),
    );
    let mul_ring_err = engine.multiply_polynomials(
        build_ring_multiply_params(RingMultiplyParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_ring_multiply_payload(&a0, &wrong_poly, RingMultiplyPayloadOverrides),
    );
    let ip_ntt = engine
        .ntt_inner_product(
            build_ntt_inner_product_params(NttInnerProductParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ntt_inner_product_payload(
                &[a0_ntt, a1_ntt],
                &[b0_ntt, b1_ntt],
                NttInnerProductPayloadOverrides,
            ),
        )
        .expect("ntt_inner_product succeeds")
        .inner_product;
    let ip_poly = engine
        .ntt_inverse(
            build_ntt_inverse_params(NttInverseParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ntt_inverse_payload(&ip_ntt, NttInversePayloadOverrides),
        )
        .expect("ntt_inverse succeeds")
        .polynomial;
    let p0 = engine
        .multiply_polynomials(
            build_ring_multiply_params(RingMultiplyParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ring_multiply_payload(&a0, &b0, RingMultiplyPayloadOverrides),
        )
        .expect("p0")
        .product;
    let p1 = engine
        .multiply_polynomials(
            build_ring_multiply_params(RingMultiplyParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_ring_multiply_payload(&a1, &b1, RingMultiplyPayloadOverrides),
        )
        .expect("p1")
        .product;
    let expected_sum = engine
        .add_mod(
            build_ring_add_mod_params(RingAddModParamsOverrides { ring: Some(ring) }),
            build_ring_add_mod_payload(&p0, &p1, RingAddModPayloadOverrides),
        )
        .expect("sum")
        .sum;

    // Assert
    assert_eq!(
        empty_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        over_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        len_err,
        Err(LatticeRingError::VectorLengthMismatch {
            lhs_len: 2,
            rhs_len: 1,
        })
    );
    let expected_mismatch = LatticeRingError::RingDescriptorMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        expected_modulus: CT_MLWE_CAT3_NTT_P,
        actual_degree: CyclotomicDegree::Subring128,
        actual_modulus: E77_SET2_P,
    };
    assert_eq!(ring_err, Err(expected_mismatch.clone()));
    assert_eq!(mul_ring_err, Err(expected_mismatch));
    assert_eq!(ip_poly, expected_sum);
    // (3 + 5X)(7 + 2X^127) + 11*(4X) = (21 - 10) + (35 + 44)X + 6X^127 = 11 + 79X + 6X^127
    assert_eq!(ip_poly.coefficients()[0], 11);
    assert_eq!(ip_poly.coefficients()[1], 79);
    assert_eq!(ip_poly.coefficients()[127], 6);
} // ntt_inner_product_and_multiply_polynomials_enforce_bounds_and_match_direct_sum_of_products
