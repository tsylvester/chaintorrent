//! Unit tests proving `4`-prime `60`-bit CRT-NTT exact `signed_negacyclic_mul` and
//! `signed_negacyclic_inner_product` (`∑_{i=0}^{m-1} a_i * b_i`) across `Primary256` and `Subring128`,
//! including huge intermediate cancellation, boundary extremes, and lowest-index overflow refusals.

#![allow(clippy::expect_used)]

use super::interface::{
    CyclotomicDegree, LatticeRingError, MAX_MODULE_DIMENSION, RING_DEGREE_PRIMARY, RING_DEGREE_ZKP,
    SignedPolynomial, SignedRingOperation,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    DEFAULT_LATTICE_RING_TEST_SEED, SeededSignedPolynomialParams,
    SignedPolynomialConstructorParamsOverrides, build_seeded_signed_polynomial,
    build_signed_polynomial,
};
use super::mock_ops::{
    LatticeRingEngineConstructorParamsOverrides, SignedNegacyclicInnerProductParamsOverrides,
    SignedNegacyclicInnerProductPayloadOverrides,
    SignedNegacyclicInnerProductSuccessReturnOverrides, SignedNegacyclicMulParamsOverrides,
    SignedNegacyclicMulPayloadOverrides, build_lattice_ring_engine,
    build_signed_negacyclic_inner_product_params, build_signed_negacyclic_inner_product_payload,
    build_signed_negacyclic_inner_product_success_return, build_signed_negacyclic_mul_params,
    build_signed_negacyclic_mul_payload,
};

fn schoolbook_negacyclic_inner_product(
    lhs: &[SignedPolynomial],
    rhs: &[SignedPolynomial],
    d: usize,
) -> Vec<i64> {
    let mut acc = vec![0_i128; d];
    for (a_poly, b_poly) in lhs.iter().zip(rhs.iter()) {
        let a = a_poly.coefficients();
        let b = b_poly.coefficients();
        let mut idx: usize = 0;
        while idx < d {
            let mut sum: i128 = 0;
            let mut j: usize = 0;
            while j <= idx {
                sum = sum.saturating_add(
                    i128::from(a[j]).saturating_mul(i128::from(b[idx.saturating_sub(j)])),
                );
                j = j.saturating_add(1);
            }
            let mut j_wrap = idx.saturating_add(1);
            while j_wrap < d {
                let k = d.saturating_add(idx).saturating_sub(j_wrap);
                sum = sum.saturating_sub(i128::from(a[j_wrap]).saturating_mul(i128::from(b[k])));
                j_wrap = j_wrap.saturating_add(1);
            }
            acc[idx] = acc[idx].saturating_add(sum);
            idx = idx.saturating_add(1);
        }
    }
    acc.into_iter()
        .map(|v| i64::try_from(v).expect("reference coefficient fits i64"))
        .collect()
}

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-MUL-SUCCESS@v2, BRANCH-SIGNED-MUL-OVERFLOW@v2
/// Contract: 4-prime 60-bit CRT-NTT signed_negacyclic_mul matches exact schoolbook negacyclic convolution across Primary256 and Subring128, preserves extreme (-i64::MAX)..=i64::MAX outputs, and halts at the lowest offending index including exact i64::MIN.
/// Arrange: seeded Primary256 and Subring128 signed polynomial pairs, an extreme exact-boundary pair producing ±i64::MAX, and an overflow pair whose exact coefficient is i64::MIN at index 3 and 2*i64::MAX at index 5.
/// Act: invoke signed_negacyclic_mul on all four pairs.
/// Assert: seeded Primary256 and Subring128 outputs match independent schoolbook convolution coefficient-for-coefficient, extreme boundary yields -i64::MAX and +i64::MAX, and overflow pair returns Err(SignedArithmeticOverflow { operation: NegacyclicMul, index: 3 }).
#[test]
fn signed_negacyclic_mul_crt_ntt_matches_schoolbook_and_catches_i64_min_boundary() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let p256_a = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Primary256,
        coefficient_bound: 50_000,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 41,
    });
    let p256_b = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Primary256,
        coefficient_bound: 50_000,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 42,
    });
    let p128_a = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Subring128,
        coefficient_bound: 75_000,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 43,
    });
    let p128_b = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Subring128,
        coefficient_bound: 75_000,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 44,
    });

    let mut ext_a_c = vec![0_i64; RING_DEGREE_ZKP];
    ext_a_c[0] = i64::MAX;
    ext_a_c[2] = -i64::MAX;
    let mut ext_b_c = vec![0_i64; RING_DEGREE_ZKP];
    ext_b_c[0] = -1;
    let ext_a = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ext_a_c),
    });
    let ext_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ext_b_c),
    });

    // At index 3: a[3] * b[0] - a[4] * b[127] = i64::MAX * (-1) - 1 * 1 = i64::MIN (must overflow!)
    // At index 5: a[5] * b[0] - a[6] * b[127] = -i64::MAX * (-1) - (-i64::MAX) * 1 = 2 * i64::MAX
    let mut min_ovf_a_c = vec![0_i64; RING_DEGREE_ZKP];
    min_ovf_a_c[3] = i64::MAX;
    min_ovf_a_c[4] = 1;
    min_ovf_a_c[5] = -i64::MAX;
    min_ovf_a_c[6] = -i64::MAX;
    let mut min_ovf_b_c = vec![0_i64; RING_DEGREE_ZKP];
    min_ovf_b_c[0] = -1;
    min_ovf_b_c[127] = 1;
    let min_ovf_a = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(min_ovf_a_c),
    });
    let min_ovf_b = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(min_ovf_b_c),
    });

    // Act
    let prod_256 = engine
        .signed_negacyclic_mul(
            build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
            }),
            build_signed_negacyclic_mul_payload(
                &p256_a,
                &p256_b,
                SignedNegacyclicMulPayloadOverrides,
            ),
        )
        .expect("Primary256 CRT-NTT signed_negacyclic_mul succeeds")
        .product;
    let prod_128 = engine
        .signed_negacyclic_mul(
            build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_negacyclic_mul_payload(
                &p128_a,
                &p128_b,
                SignedNegacyclicMulPayloadOverrides,
            ),
        )
        .expect("Subring128 CRT-NTT signed_negacyclic_mul succeeds")
        .product;
    let ext_prod = engine
        .signed_negacyclic_mul(
            build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_negacyclic_mul_payload(
                &ext_a,
                &ext_b,
                SignedNegacyclicMulPayloadOverrides,
            ),
        )
        .expect("exact ±i64::MAX product succeeds")
        .product;
    let min_ovf_err = engine.signed_negacyclic_mul(
        build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_mul_payload(
            &min_ovf_a,
            &min_ovf_b,
            SignedNegacyclicMulPayloadOverrides,
        ),
    );

    // Assert
    let expected_256 =
        schoolbook_negacyclic_inner_product(&[p256_a], &[p256_b], RING_DEGREE_PRIMARY);
    let expected_128 = schoolbook_negacyclic_inner_product(&[p128_a], &[p128_b], RING_DEGREE_ZKP);
    assert_eq!(prod_256.coefficients(), expected_256.as_slice());
    assert_eq!(prod_128.coefficients(), expected_128.as_slice());
    assert_eq!(ext_prod.coefficients()[0], -i64::MAX);
    assert_eq!(ext_prod.coefficients()[2], i64::MAX);
    assert_eq!(
        min_ovf_err,
        Err(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::NegacyclicMul,
            index: 3,
        })
    );
} // signed_negacyclic_mul_crt_ntt_matches_schoolbook_and_catches_i64_min_boundary

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-INNER-PRODUCT-DIMENSION-OUT-OF-BOUNDS, BRANCH-SIGNED-INNER-PRODUCT-LENGTH-MISMATCH, BRANCH-SIGNED-INNER-PRODUCT-DEGREE-MISMATCH
/// Contract: signed_negacyclic_inner_product checks module dimension (1..=MAX_MODULE_DIMENSION) first, vector length equality second, and ascending lhs[i]-then-rhs[i] degree match third.
/// Arrange: empty lhs with mismatched rhs, over-limit 257-element vectors, unequal-length (2 vs 1) vectors with a wrong-degree polynomial, and equal-length vectors with degree mismatches on lhs[1] and rhs[0].
/// Act: invoke signed_negacyclic_inner_product across all five invalid inputs.
/// Assert: each invalid input returns its exact precedent LatticeRingError variant and payload fields.
#[test]
fn signed_negacyclic_inner_product_enforces_dimension_length_and_degree_guards() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let poly_128 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: None,
    });
    let poly_256 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let over_limit = vec![poly_128.clone(); MAX_MODULE_DIMENSION.saturating_add(1)];

    // Act
    let empty_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &[],
            std::slice::from_ref(&poly_256),
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );
    let over_limit_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &over_limit,
            &over_limit,
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );
    let len_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &[poly_128.clone(), poly_256.clone()],
            std::slice::from_ref(&poly_128),
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );
    let lhs_deg_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &[poly_128.clone(), poly_256.clone()],
            &[poly_128.clone(), poly_128.clone()],
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );
    let rhs_deg_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &[poly_128.clone(), poly_128.clone()],
            &[poly_256, poly_128],
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );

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
        over_limit_err,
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
    let expected_deg_err = LatticeRingError::DegreeMismatch {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    };
    assert_eq!(lhs_deg_err, Err(expected_deg_err.clone()));
    assert_eq!(rhs_deg_err, Err(expected_deg_err));
} // signed_negacyclic_inner_product_enforces_dimension_length_and_degree_guards

/// Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-INNER-PRODUCT-OVERFLOW, BRANCH-SIGNED-INNER-PRODUCT-SUCCESS
/// Contract: signed_negacyclic_inner_product evaluates exact ∑ a_i * b_i via 4-prime 60-bit CRT-NTT without modular wrap even under huge intermediate cancellation, and halts at the lowest output index overflowing (-i64::MAX)..=i64::MAX.
/// Arrange: seeded Primary256 (m = 4) and Subring128 (m = 3) vectors, a 2-term cancellation pair where each individual term exceeds i128::MAX while the exact sum equals ±i64::MAX * (1 + X), and an overflowing pair hitting i64::MIN at index 2 and 2*i64::MAX at index 5.
/// Act: invoke signed_negacyclic_inner_product across all four inputs and build a default success-return fixture.
/// Assert: Primary256 and Subring128 inner products match independent schoolbook sums, the huge cancellation yields exact ±i64::MAX at indices 0..=1 and 0 elsewhere, the overflowing pair reports lowest index 2 with NegacyclicInnerProduct, and the success-return builder matches the computed polynomial.
#[test]
fn signed_negacyclic_inner_product_computes_exact_sums_cancellation_and_lowest_overflow() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let lhs_256: Vec<_> = (0_u64..4)
        .map(|idx| {
            build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: 25_000,
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: 60 + idx,
            })
        })
        .collect();
    let rhs_256: Vec<_> = (0_u64..4)
        .map(|idx| {
            build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: 25_000,
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: 70 + idx,
            })
        })
        .collect();
    let lhs_128: Vec<_> = (0_u64..3)
        .map(|idx| {
            build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree: CyclotomicDegree::Subring128,
                coefficient_bound: 40_000,
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: 80 + idx,
            })
        })
        .collect();
    let rhs_128: Vec<_> = (0_u64..3)
        .map(|idx| {
            build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree: CyclotomicDegree::Subring128,
                coefficient_bound: 40_000,
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: 90 + idx,
            })
        })
        .collect();

    // Exact cancellation of > i128::MAX intermediate terms:
    // a0 = M * (1 + X), b0 = M * (1 + X) -> coeff 1 is 2 * M^2 > i128::MAX
    // a1 = M * (1 + X), b1 = -M * (1 + X) + 1 -> a0*b0 + a1*b1 = M * (1 + X)
    let mut big_pos_c = vec![0_i64; RING_DEGREE_PRIMARY];
    big_pos_c[0] = i64::MAX;
    big_pos_c[1] = i64::MAX;
    let mut big_neg_plus_one_c = vec![0_i64; RING_DEGREE_PRIMARY];
    big_neg_plus_one_c[0] = -i64::MAX + 1;
    big_neg_plus_one_c[1] = -i64::MAX;
    let big_pos = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(big_pos_c),
    });
    let big_neg_plus_one = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(big_neg_plus_one_c),
    });

    // Overflow at index 2 (i64::MIN = -i64::MAX - 1) and index 5 (2 * i64::MAX):
    let mut ovf_l0_c = vec![0_i64; RING_DEGREE_ZKP];
    ovf_l0_c[2] = -i64::MAX;
    ovf_l0_c[5] = i64::MAX;
    let mut ovf_r0_c = vec![0_i64; RING_DEGREE_ZKP];
    ovf_r0_c[0] = 1;
    let mut ovf_l1_c = vec![0_i64; RING_DEGREE_ZKP];
    ovf_l1_c[2] = -1;
    ovf_l1_c[5] = i64::MAX;
    let ovf_l0 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ovf_l0_c),
    });
    let ovf_r0 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ovf_r0_c),
    });
    let ovf_l1 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(ovf_l1_c),
    });

    // Act
    let res_256 = engine
        .signed_negacyclic_inner_product(
            build_signed_negacyclic_inner_product_params(
                SignedNegacyclicInnerProductParamsOverrides {
                    degree: Some(CyclotomicDegree::Primary256),
                },
            ),
            build_signed_negacyclic_inner_product_payload(
                &lhs_256,
                &rhs_256,
                SignedNegacyclicInnerProductPayloadOverrides,
            ),
        )
        .expect("Primary256 signed_negacyclic_inner_product succeeds");
    let res_128 = engine
        .signed_negacyclic_inner_product(
            build_signed_negacyclic_inner_product_params(
                SignedNegacyclicInnerProductParamsOverrides {
                    degree: Some(CyclotomicDegree::Subring128),
                },
            ),
            build_signed_negacyclic_inner_product_payload(
                &lhs_128,
                &rhs_128,
                SignedNegacyclicInnerProductPayloadOverrides,
            ),
        )
        .expect("Subring128 signed_negacyclic_inner_product succeeds");
    let cancel_res = engine
        .signed_negacyclic_inner_product(
            build_signed_negacyclic_inner_product_params(
                SignedNegacyclicInnerProductParamsOverrides {
                    degree: Some(CyclotomicDegree::Primary256),
                },
            ),
            build_signed_negacyclic_inner_product_payload(
                &[big_pos.clone(), big_pos.clone()],
                &[big_pos, big_neg_plus_one],
                SignedNegacyclicInnerProductPayloadOverrides,
            ),
        )
        .expect("exact >i128::MAX cancellation succeeds")
        .inner_product;
    let ovf_err = engine.signed_negacyclic_inner_product(
        build_signed_negacyclic_inner_product_params(SignedNegacyclicInnerProductParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_signed_negacyclic_inner_product_payload(
            &[ovf_l0, ovf_l1],
            &[ovf_r0.clone(), ovf_r0],
            SignedNegacyclicInnerProductPayloadOverrides,
        ),
    );
    let built_return = build_signed_negacyclic_inner_product_success_return(
        SignedNegacyclicInnerProductSuccessReturnOverrides {
            inner_product: Some(res_128.inner_product.clone()),
        },
    );

    // Assert
    let expected_256 = schoolbook_negacyclic_inner_product(&lhs_256, &rhs_256, RING_DEGREE_PRIMARY);
    let expected_128 = schoolbook_negacyclic_inner_product(&lhs_128, &rhs_128, RING_DEGREE_ZKP);
    assert_eq!(
        res_256.inner_product.coefficients(),
        expected_256.as_slice()
    );
    assert_eq!(
        res_128.inner_product.coefficients(),
        expected_128.as_slice()
    );
    assert_eq!(cancel_res.coefficients()[0], i64::MAX);
    assert_eq!(cancel_res.coefficients()[1], i64::MAX);
    assert!(cancel_res.coefficients()[2..].iter().all(|&c| c == 0));
    assert_eq!(
        ovf_err,
        Err(LatticeRingError::SignedArithmeticOverflow {
            operation: SignedRingOperation::NegacyclicInnerProduct,
            index: 2,
        })
    );
    assert_eq!(built_return, res_128);
} // signed_negacyclic_inner_product_computes_exact_sums_cancellation_and_lowest_overflow
