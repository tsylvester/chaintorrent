//! Unit tests proving composite CRT (`q = p * q_2`) Garner reconstruction, isometric `Primary256 ↔ Subring128`
//! split/join, and bijective balanced radix-`2^{18}` (`[-131_072, 131_071]`) decomposition/recombination branches
//! of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    C12_CAT3_STAT_P, CyclotomicDegree, E77_SET1_Q, E77_SET2_P, E77_SET2_Q2, LatticeRingError,
    MAX_RADIX_2_18_LIMBS, RADIX_2_18_MAX_DIGIT, RADIX_2_18_MIN_DIGIT, RING_DEGREE_PRIMARY,
    RING_DEGREE_ZKP,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtRingPolynomialConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_crt_ring_polynomial, build_prime_ring_descriptor, build_signed_polynomial,
};
use super::mock_ntt_crt::{
    CrtEmbedSignedParamsOverrides, CrtEmbedSignedPayloadOverrides, CrtMultiplyParamsOverrides,
    CrtMultiplyPayloadOverrides, CrtReconstructCenteredParamsOverrides,
    CrtReconstructCenteredPayloadOverrides, DecomposeRadix2Pow18ParamsOverrides,
    DecomposeRadix2Pow18PayloadOverrides, JoinD128ToD256ParamsOverrides,
    JoinD128ToD256PayloadOverrides, RecombineRadix2Pow18ParamsOverrides,
    RecombineRadix2Pow18PayloadOverrides, SplitD256ToD128ParamsOverrides,
    SplitD256ToD128PayloadOverrides, build_crt_embed_signed_params, build_crt_embed_signed_payload,
    build_crt_multiply_params, build_crt_multiply_payload, build_crt_reconstruct_centered_params,
    build_crt_reconstruct_centered_payload, build_decompose_radix_2_pow_18_params,
    build_decompose_radix_2_pow_18_payload, build_join_d128_to_d256_params,
    build_join_d128_to_d256_payload, build_recombine_radix_2_pow_18_params,
    build_recombine_radix_2_pow_18_payload, build_split_d256_to_d128_params,
    build_split_d256_to_d128_payload,
};
use super::mock_ops::{
    LatticeRingEngineConstructorParamsOverrides, SignedNegacyclicMulParamsOverrides,
    SignedNegacyclicMulPayloadOverrides, build_lattice_ring_engine,
    build_signed_negacyclic_mul_params, build_signed_negacyclic_mul_payload,
};

/// Covers: CR-08@v2, E93@v2, BRANCH-CRT-EMBED-DEGREE-MISMATCH, BRANCH-CRT-EMBED-SUCCESS, BRANCH-CRT-MUL-DESCRIPTOR-MISMATCH, BRANCH-CRT-MUL-SUCCESS, BRANCH-CRT-RECONSTRUCT-DESCRIPTOR-MISMATCH, BRANCH-CRT-RECONSTRUCT-SUCCESS
/// Contract: crt_embed_signed, crt_multiply, and crt_reconstruct_centered enforce degree and CRT descriptor matching and reconstruct exact centered products modulo q = p * q_2.
/// Arrange: Subring128 CRT descriptor (3253, 660061), mismatched CRT descriptor (3253, 1_073_741_789), mismatched Primary256 signed polynomial, and signed operands whose product spans [-500_000, 500_000] (exceeding p = 3253 while fitting in q = 2_147_178_433).
/// Act: test refusal branches and reconstruct crt_multiply(crt_embed(a), crt_embed(b)) via crt_reconstruct_centered.
/// Assert: refusals return exact DegreeMismatch / CrtDescriptorMismatch errors and Garner reconstruction equals exact signed_negacyclic_mul.
#[test]
fn composite_crt_embed_multiply_and_reconstruct_recover_exact_centered_convolution() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let p_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });
    let q2_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_Q2),
    });
    let alt_q2_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let crt_ring =
        build_composite_crt_ring_descriptor(CompositeCrtRingDescriptorConstructorParamsOverrides {
            primary_ring: Some(p_ring.clone()),
            auxiliary_ring: Some(q2_ring),
        });
    let other_crt_ring =
        build_composite_crt_ring_descriptor(CompositeCrtRingDescriptorConstructorParamsOverrides {
            primary_ring: Some(p_ring),
            auxiliary_ring: Some(alt_q2_ring),
        });
    let wrong_deg_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let wrong_crt_poly = build_crt_ring_polynomial(CrtRingPolynomialConstructorParamsOverrides {
        crt_ring: Some(other_crt_ring),
        primary: None,
        auxiliary: None,
    });

    let mut a_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    a_coeffs[0] = 700;
    a_coeffs[1] = -650;
    let mut b_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    b_coeffs[0] = -600;
    b_coeffs[1] = 550;
    let a_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(a_coeffs),
    });
    let b_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(b_coeffs),
    });

    // Act
    let embed_err = engine.crt_embed_signed(
        build_crt_embed_signed_params(CrtEmbedSignedParamsOverrides {
            crt_ring: Some(crt_ring.clone()),
        }),
        build_crt_embed_signed_payload(&wrong_deg_poly, CrtEmbedSignedPayloadOverrides),
    );
    let crt_a = engine
        .crt_embed_signed(
            build_crt_embed_signed_params(CrtEmbedSignedParamsOverrides {
                crt_ring: Some(crt_ring.clone()),
            }),
            build_crt_embed_signed_payload(&a_signed, CrtEmbedSignedPayloadOverrides),
        )
        .expect("crt_embed_signed a")
        .crt_polynomial;
    let crt_b = engine
        .crt_embed_signed(
            build_crt_embed_signed_params(CrtEmbedSignedParamsOverrides {
                crt_ring: Some(crt_ring.clone()),
            }),
            build_crt_embed_signed_payload(&b_signed, CrtEmbedSignedPayloadOverrides),
        )
        .expect("crt_embed_signed b")
        .crt_polynomial;
    let mul_err = engine.crt_multiply(
        build_crt_multiply_params(CrtMultiplyParamsOverrides {
            crt_ring: Some(crt_ring.clone()),
        }),
        build_crt_multiply_payload(&crt_a, &wrong_crt_poly, CrtMultiplyPayloadOverrides),
    );
    let recon_err = engine.crt_reconstruct_centered(
        build_crt_reconstruct_centered_params(CrtReconstructCenteredParamsOverrides {
            crt_ring: Some(crt_ring.clone()),
        }),
        build_crt_reconstruct_centered_payload(
            &wrong_crt_poly,
            CrtReconstructCenteredPayloadOverrides,
        ),
    );
    let crt_prod = engine
        .crt_multiply(
            build_crt_multiply_params(CrtMultiplyParamsOverrides {
                crt_ring: Some(crt_ring.clone()),
            }),
            build_crt_multiply_payload(&crt_a, &crt_b, CrtMultiplyPayloadOverrides),
        )
        .expect("crt_multiply succeeds")
        .product;
    let reconstructed = engine
        .crt_reconstruct_centered(
            build_crt_reconstruct_centered_params(CrtReconstructCenteredParamsOverrides {
                crt_ring: Some(crt_ring),
            }),
            build_crt_reconstruct_centered_payload(
                &crt_prod,
                CrtReconstructCenteredPayloadOverrides,
            ),
        )
        .expect("crt_reconstruct_centered succeeds")
        .centered_coefficients;
    let exact_prod = engine
        .signed_negacyclic_mul(
            build_signed_negacyclic_mul_params(SignedNegacyclicMulParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_signed_negacyclic_mul_payload(
                &a_signed,
                &b_signed,
                SignedNegacyclicMulPayloadOverrides,
            ),
        )
        .expect("exact signed product")
        .product;

    // Assert
    assert_eq!(
        embed_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    let expected_crt_err = LatticeRingError::CrtDescriptorMismatch {
        expected_primary: E77_SET2_P,
        expected_auxiliary: E77_SET2_Q2,
        actual_primary: E77_SET2_P,
        actual_auxiliary: C12_CAT3_STAT_P,
    };
    assert_eq!(mul_err, Err(expected_crt_err.clone()));
    assert_eq!(recon_err, Err(expected_crt_err));
    let expected_i128: Vec<i128> = exact_prod
        .coefficients()
        .iter()
        .map(|&c| i128::from(c))
        .collect();
    assert_eq!(reconstructed, expected_i128);
    assert_eq!(reconstructed[0], -420_000_i128);
    assert_eq!(reconstructed[1], 775_000_i128);
    assert_eq!(reconstructed[2], -357_500_i128);
} // composite_crt_embed_multiply_and_reconstruct_recover_exact_centered_convolution

/// Covers: CR-08@v2, E93@v2, BRANCH-SUBRING-SPLIT-INVALID-DEGREE, BRANCH-SUBRING-SPLIT-SUCCESS, BRANCH-SUBRING-JOIN-INVALID-DEGREE, BRANCH-SUBRING-JOIN-SUCCESS
/// Contract: split_d256_to_d128_subring refuses Subring128 input, join_d128_subring_to_d256 refuses Primary256 halves (even then odd), and split/join bijectively interleaves even/odd indices.
/// Arrange: Primary256 polynomial with distinct signed values (-1000 - i at 2*i, 2000 + i at 2*i + 1) and Subring128 polynomial.
/// Act: test invalid degree refusals on split and join, then split Primary256 into (even_half, odd_half) and join back.
/// Assert: refusals return SubringDegreeInvalid, even_half[i] == -1000 - i, odd_half[i] == 2000 + i, and joined polynomial equals the input.
#[test]
fn subring_split_and_join_enforce_degrees_and_interleave_isometrically() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let subring_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: None,
    });
    let mut d256_coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    for idx in 0..RING_DEGREE_ZKP {
        let i_val = i64::try_from(idx).expect("idx fits i64");
        d256_coeffs[2 * idx] = -1_000 - i_val;
        d256_coeffs[2 * idx + 1] = 2_000 + i_val;
    }
    let primary_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(d256_coeffs),
    });

    // Act
    let split_err = engine.split_d256_to_d128_subring(
        build_split_d256_to_d128_params(SplitD256ToD128ParamsOverrides),
        build_split_d256_to_d128_payload(&subring_poly, SplitD256ToD128PayloadOverrides),
    );
    let join_even_err = engine.join_d128_subring_to_d256(
        build_join_d128_to_d256_params(JoinD128ToD256ParamsOverrides),
        build_join_d128_to_d256_payload(
            &primary_poly,
            &subring_poly,
            JoinD128ToD256PayloadOverrides,
        ),
    );
    let join_odd_err = engine.join_d128_subring_to_d256(
        build_join_d128_to_d256_params(JoinD128ToD256ParamsOverrides),
        build_join_d128_to_d256_payload(
            &subring_poly,
            &primary_poly,
            JoinD128ToD256PayloadOverrides,
        ),
    );
    let split_ok = engine
        .split_d256_to_d128_subring(
            build_split_d256_to_d128_params(SplitD256ToD128ParamsOverrides),
            build_split_d256_to_d128_payload(&primary_poly, SplitD256ToD128PayloadOverrides),
        )
        .expect("split succeeds");
    let join_ok = engine
        .join_d128_subring_to_d256(
            build_join_d128_to_d256_params(JoinD128ToD256ParamsOverrides),
            build_join_d128_to_d256_payload(
                &split_ok.even_half,
                &split_ok.odd_half,
                JoinD128ToD256PayloadOverrides,
            ),
        )
        .expect("join succeeds");

    // Assert
    assert_eq!(
        split_err,
        Err(LatticeRingError::SubringDegreeInvalid {
            expected_degree: CyclotomicDegree::Primary256,
            actual_degree: CyclotomicDegree::Subring128,
        })
    );
    let expected_join_err = Err(LatticeRingError::SubringDegreeInvalid {
        expected_degree: CyclotomicDegree::Subring128,
        actual_degree: CyclotomicDegree::Primary256,
    });
    assert_eq!(join_even_err, expected_join_err);
    assert_eq!(join_odd_err, expected_join_err);
    assert_eq!(split_ok.even_half.coefficients()[0], -1_000);
    assert_eq!(split_ok.even_half.coefficients()[127], -1_127);
    assert_eq!(split_ok.odd_half.coefficients()[0], 2_000);
    assert_eq!(split_ok.odd_half.coefficients()[127], 2_127);
    assert_eq!(join_ok.combined, primary_poly);
} // subring_split_and_join_enforce_degrees_and_interleave_isometrically

/// Covers: CR-08@v2, E93@v2, BRANCH-RADIX-DECOMPOSE-LIMB-COUNT-OUT-OF-BOUNDS, BRANCH-RADIX-DECOMPOSE-DEGREE-MISMATCH, BRANCH-RADIX-DECOMPOSE-OUT-OF-RANGE, BRANCH-RADIX-DECOMPOSE-SUCCESS, BRANCH-RADIX-RECOMBINE-LIMB-COUNT-OUT-OF-BOUNDS, BRANCH-RADIX-RECOMBINE-DEGREE-MISMATCH, BRANCH-RADIX-RECOMBINE-LIMB-OUT-OF-BOUNDS, BRANCH-RADIX-RECOMBINE-SUCCESS
/// Contract: decompose_radix_2_18 and recombine_radix_2_18 enforce 1..=3 limb counts, degree matching, exact 54-bit [-9_007_233_614_610_432, 9_007_164_894_871_551] range, and canonical [-131_072, 131_071] digits.
/// Arrange: Subring128 target ring (E77_SET1_Q), exact 3-limb extremes (-9_007_233_614_610_432 and 9_007_164_894_871_551), out-of-range value at index 4, and non-canonical digit 131_072 at (limb 1, coeff 3).
/// Act: invoke decompose_radix_2_18 and recombine_radix_2_18 across all refusal and boundary-extreme cases.
/// Assert: every refusal reports its exact lowest offending index/limb, extremes decompose to all -131_072 and all 131_071 digits, and recombine recovers the exact source polynomial.
#[test]
fn radix_2_18_decompose_and_recombine_enforce_bijective_canonical_limbs() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let target_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET1_Q),
    });
    let primary_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut extreme_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    extreme_coeffs[0] = -9_007_233_614_610_432;
    extreme_coeffs[1] = 9_007_164_894_871_551;
    extreme_coeffs[2] = -131_073;
    let extreme_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(extreme_coeffs),
    });

    let mut oob_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    oob_coeffs[4] = 9_007_164_894_871_552;
    oob_coeffs[9] = -9_007_233_614_610_433;
    let oob_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(oob_coeffs),
    });

    // Act
    let dec_limb0_err = engine.decompose_radix_2_18(
        build_decompose_radix_2_pow_18_params(DecomposeRadix2Pow18ParamsOverrides {
            target_ring: Some(target_ring.clone()),
            limb_count: Some(0),
        }),
        build_decompose_radix_2_pow_18_payload(&extreme_poly, DecomposeRadix2Pow18PayloadOverrides),
    );
    let dec_deg_err = engine.decompose_radix_2_18(
        build_decompose_radix_2_pow_18_params(DecomposeRadix2Pow18ParamsOverrides {
            target_ring: Some(target_ring.clone()),
            limb_count: Some(3),
        }),
        build_decompose_radix_2_pow_18_payload(&primary_poly, DecomposeRadix2Pow18PayloadOverrides),
    );
    let dec_range_err = engine.decompose_radix_2_18(
        build_decompose_radix_2_pow_18_params(DecomposeRadix2Pow18ParamsOverrides {
            target_ring: Some(target_ring.clone()),
            limb_count: Some(3),
        }),
        build_decompose_radix_2_pow_18_payload(&oob_poly, DecomposeRadix2Pow18PayloadOverrides),
    );
    let split = engine
        .decompose_radix_2_18(
            build_decompose_radix_2_pow_18_params(DecomposeRadix2Pow18ParamsOverrides {
                target_ring: Some(target_ring),
                limb_count: Some(3),
            }),
            build_decompose_radix_2_pow_18_payload(
                &extreme_poly,
                DecomposeRadix2Pow18PayloadOverrides,
            ),
        )
        .expect("extreme 54-bit values decompose in 3 limbs")
        .split;

    let rec_empty_err = engine.recombine_radix_2_18(
        build_recombine_radix_2_pow_18_params(RecombineRadix2Pow18ParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_recombine_radix_2_pow_18_payload(&[], RecombineRadix2Pow18PayloadOverrides),
    );
    let rec_deg_err = engine.recombine_radix_2_18(
        build_recombine_radix_2_pow_18_params(RecombineRadix2Pow18ParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_recombine_radix_2_pow_18_payload(
            &[split.signed_limbs[0].clone(), primary_poly],
            RecombineRadix2Pow18PayloadOverrides,
        ),
    );
    let mut bad_digit_coeffs = vec![0_i64; RING_DEGREE_ZKP];
    bad_digit_coeffs[3] = RADIX_2_18_MAX_DIGIT + 1;
    bad_digit_coeffs[8] = RADIX_2_18_MIN_DIGIT - 1;
    let bad_limb = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(bad_digit_coeffs),
    });
    let rec_digit_err = engine.recombine_radix_2_18(
        build_recombine_radix_2_pow_18_params(RecombineRadix2Pow18ParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_recombine_radix_2_pow_18_payload(
            &[split.signed_limbs[0].clone(), bad_limb],
            RecombineRadix2Pow18PayloadOverrides,
        ),
    );
    let recombined = engine
        .recombine_radix_2_18(
            build_recombine_radix_2_pow_18_params(RecombineRadix2Pow18ParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_recombine_radix_2_pow_18_payload(
                &split.signed_limbs,
                RecombineRadix2Pow18PayloadOverrides,
            ),
        )
        .expect("canonical digits recombine")
        .recombined;

    // Assert
    assert_eq!(
        dec_limb0_err,
        Err(LatticeRingError::RadixLimbCountOutOfBounds {
            min_limbs: 1,
            max_limbs: MAX_RADIX_2_18_LIMBS,
            actual_limbs: 0,
        })
    );
    assert_eq!(
        dec_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        dec_range_err,
        Err(LatticeRingError::RadixDecompositionOutOfRange {
            index: 4,
            limb_count: 3,
        })
    );
    assert_eq!(split.signed_limbs.len(), 3);
    assert_eq!(split.ring_limbs.len(), 3);
    assert!(
        split
            .signed_limbs
            .iter()
            .all(|limb| limb.coefficients()[0] == RADIX_2_18_MIN_DIGIT
                && limb.coefficients()[1] == RADIX_2_18_MAX_DIGIT)
    );
    assert_eq!(
        rec_empty_err,
        Err(LatticeRingError::RadixLimbCountOutOfBounds {
            min_limbs: 1,
            max_limbs: MAX_RADIX_2_18_LIMBS,
            actual_limbs: 0,
        })
    );
    assert_eq!(
        rec_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        rec_digit_err,
        Err(LatticeRingError::RadixLimbValueOutOfBounds {
            limb_index: 1,
            coefficient_index: 3,
            min_value: RADIX_2_18_MIN_DIGIT,
            max_value: RADIX_2_18_MAX_DIGIT,
            actual_value: RADIX_2_18_MAX_DIGIT + 1,
        })
    );
    assert_eq!(recombined, extreme_poly);
} // radix_2_18_decompose_and_recombine_enforce_bijective_canonical_limbs
