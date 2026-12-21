//! Unit tests proving exact integer `‖·‖_∞` and `‖·‖_2^2` norm, `BS33` `LittleEndianU64Coeffs` packing/unpacking,
//! and exact-byte-aligned unsigned bit-packing branches of [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use canonical_codec::field_frame::{EndianBoundaryError, MERKLE_U64LE_BYTES};

use super::interface::{
    CyclotomicDegree, E77_SET2_P, E77_SET2_Q2, LatticeRingError, MAX_MODULE_DIMENSION,
    MAX_UNSIGNED_BIT_PACK_WIDTH, RING_DEGREE_ZKP,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};
use super::mock_ops::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};
use super::mock_packing::{
    CheckNormBoundsParamsOverrides, CheckNormBoundsPayloadOverrides,
    PackBitPackedPolynomialParamsOverrides, PackBitPackedPolynomialPayloadOverrides,
    PackU64LeCoeffsParamsOverrides, PackU64LeCoeffsPayloadOverrides,
    PolynomialNormsParamsOverrides, PolynomialNormsPayloadOverrides,
    UnpackBitPackedPolynomialParamsOverrides, UnpackBitPackedPolynomialPayloadOverrides,
    UnpackU64LeCoeffsParamsOverrides, UnpackU64LeCoeffsPayloadOverrides,
    VectorNormsParamsOverrides, VectorNormsPayloadOverrides, build_check_norm_bounds_params,
    build_check_norm_bounds_payload, build_pack_bit_packed_polynomial_params,
    build_pack_bit_packed_polynomial_payload, build_pack_u64_le_coeffs_params,
    build_pack_u64_le_coeffs_payload, build_polynomial_norms_params,
    build_polynomial_norms_payload, build_unpack_bit_packed_polynomial_params,
    build_unpack_bit_packed_polynomial_payload, build_unpack_u64_le_coeffs_params,
    build_unpack_u64_le_coeffs_payload, build_vector_norms_params, build_vector_norms_payload,
};

/// Covers: CR-08@v2, E93@v2, BRANCH-POLY-NORMS-DEGREE-MISMATCH, BRANCH-POLY-NORMS-SQUARED-OVERFLOW, BRANCH-POLY-NORMS-SUCCESS, BRANCH-VECTOR-NORMS-DIMENSION-OUT-OF-BOUNDS, BRANCH-VECTOR-NORMS-DEGREE-MISMATCH, BRANCH-VECTOR-NORMS-SQUARED-OVERFLOW, BRANCH-VECTOR-NORMS-SUCCESS, BRANCH-NORM-CHECK-DELEGATION-FAILURE, BRANCH-NORM-CHECK-BOUND-EXCEEDED, BRANCH-NORM-CHECK-SUCCESS
/// Contract: polynomial_norms, vector_norms, and check_norm_bounds enforce dimensions and degrees, detect u128 squared-norm overflow at the exact offending coordinate, and verify exact thresholds.
/// Arrange: Subring128 polynomials [-12, 5, 0, ...] and [3, -9, 0, ...], Primary256 degree-mismatch fixture, and i64::MAX squared-norm overflow fixtures overflowing at (0, 4) and (1, 2).
/// Act: evaluate polynomial_norms, vector_norms, and check_norm_bounds across all refusal and valid cases.
/// Assert: every refusal returns its exact LatticeRingError variant/indices and valid norms equal linf = 12, l2_squared = 259.
#[test]
fn polynomial_and_vector_norms_and_bound_checks_enforce_exact_integer_contracts() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut p0_c = vec![0_i64; RING_DEGREE_ZKP];
    p0_c[0] = -12;
    p0_c[1] = 5;
    let mut p1_c = vec![0_i64; RING_DEGREE_ZKP];
    p1_c[0] = 3;
    p1_c[1] = -9;
    let p0 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(p0_c),
    });
    let p1 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(p1_c),
    });

    let poly_ovf = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![i64::MAX; RING_DEGREE_ZKP]),
    });
    let mut half_ovf_c = vec![0_i64; RING_DEGREE_ZKP];
    half_ovf_c[0] = i64::MAX;
    half_ovf_c[1] = i64::MAX;
    let half_ovf = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(half_ovf_c),
    });
    let mut second_ovf_c = vec![0_i64; RING_DEGREE_ZKP];
    second_ovf_c[0] = i64::MAX;
    second_ovf_c[1] = i64::MAX;
    second_ovf_c[2] = i64::MAX;
    let second_ovf = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(second_ovf_c),
    });
    let over_dim = vec![p0.clone(); MAX_MODULE_DIMENSION + 1];

    // Act
    let poly_deg_err = engine.polynomial_norms(
        build_polynomial_norms_params(PolynomialNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_polynomial_norms_payload(&wrong_deg, PolynomialNormsPayloadOverrides),
    );
    let poly_ovf_err = engine.polynomial_norms(
        build_polynomial_norms_params(PolynomialNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_polynomial_norms_payload(&poly_ovf, PolynomialNormsPayloadOverrides),
    );
    let poly_ok = engine
        .polynomial_norms(
            build_polynomial_norms_params(PolynomialNormsParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_polynomial_norms_payload(&p0, PolynomialNormsPayloadOverrides),
        )
        .expect("p0 norms");

    let vec_empty_err = engine.vector_norms(
        build_vector_norms_params(VectorNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_vector_norms_payload(&[], VectorNormsPayloadOverrides),
    );
    let vec_over_err = engine.vector_norms(
        build_vector_norms_params(VectorNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_vector_norms_payload(&over_dim, VectorNormsPayloadOverrides),
    );
    let vec_deg_err = engine.vector_norms(
        build_vector_norms_params(VectorNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_vector_norms_payload(&[p0.clone(), wrong_deg], VectorNormsPayloadOverrides),
    );
    let vec_ovf_err = engine.vector_norms(
        build_vector_norms_params(VectorNormsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
        }),
        build_vector_norms_payload(&[half_ovf, second_ovf], VectorNormsPayloadOverrides),
    );
    let vec_ok = engine
        .vector_norms(
            build_vector_norms_params(VectorNormsParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
            }),
            build_vector_norms_payload(&[p0.clone(), p1.clone()], VectorNormsPayloadOverrides),
        )
        .expect("vector norms");

    let check_deleg_err = engine.check_norm_bounds(
        build_check_norm_bounds_params(CheckNormBoundsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            max_linf: Some(100),
            max_l2_squared: Some(1_000),
        }),
        build_check_norm_bounds_payload(&[], CheckNormBoundsPayloadOverrides),
    );
    let check_exceed_err = engine.check_norm_bounds(
        build_check_norm_bounds_params(CheckNormBoundsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            max_linf: Some(12),
            max_l2_squared: Some(258),
        }),
        build_check_norm_bounds_payload(&[p0.clone(), p1.clone()], CheckNormBoundsPayloadOverrides),
    );
    let check_ok = engine
        .check_norm_bounds(
            build_check_norm_bounds_params(CheckNormBoundsParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                max_linf: Some(12),
                max_l2_squared: Some(259),
            }),
            build_check_norm_bounds_payload(&[p0, p1], CheckNormBoundsPayloadOverrides),
        )
        .expect("exact threshold succeeds");

    // Assert
    assert_eq!(
        poly_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        poly_ovf_err,
        Err(LatticeRingError::NormSquaredOverflow {
            polynomial_index: 0,
            coefficient_index: 4,
        })
    );
    assert_eq!(poly_ok.linf_norm, 12);
    assert_eq!(poly_ok.l2_norm_squared, 169);
    assert_eq!(
        vec_empty_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        vec_over_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        vec_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        vec_ovf_err,
        Err(LatticeRingError::NormSquaredOverflow {
            polynomial_index: 1,
            coefficient_index: 2,
        })
    );
    assert_eq!(vec_ok.linf_norm, 12);
    assert_eq!(vec_ok.l2_norm_squared, 259);
    assert_eq!(
        check_deleg_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        check_exceed_err,
        Err(LatticeRingError::NormBoundExceeded {
            actual_linf: 12,
            max_linf: 12,
            actual_l2_squared: 259,
            max_l2_squared: 258,
        })
    );
    assert_eq!(check_ok.linf_norm, 12);
    assert_eq!(check_ok.l2_norm_squared, 259);
} // polynomial_and_vector_norms_and_bound_checks_enforce_exact_integer_contracts

/// Covers: CR-09@v2, E93@v2, BRANCH-PACK-U64LE-RING-MISMATCH, BRANCH-PACK-U64LE-SUCCESS, BRANCH-UNPACK-U64LE-ENDIAN-BOUNDARY-REFUSAL, BRANCH-UNPACK-U64LE-COUNT-MISMATCH, BRANCH-UNPACK-U64LE-SUCCESS
/// Contract: pack_u64le_coeffs and unpack_u64le_coeffs delegate BS33 8-byte little-endian validation to LittleEndianU64Coeffs, enforce exact degree count, and round-trip canonical residues.
/// Arrange: Subring128 ring (p = 3253), mismatched ring (q_2 = 660061), unaligned 13-byte slice, truncated 8-byte slice, and valid 1024-byte u64le frame.
/// Act: evaluate pack_u64le_coeffs and unpack_u64le_coeffs across all refusal and valid cases.
/// Assert: ring mismatch, unaligned EndianBoundary(UnalignedCoefficientBytes) (with source downcasting), and count mismatch fail as specified, and 1024-byte frame round-trips.
#[test]
fn u64le_packing_and_unpacking_delegate_bs33_checks_and_round_trip() {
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
    let poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: None,
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });
    let unaligned = [0_u8; 13];
    let one_word = 42_u64.to_le_bytes();

    // Act
    let pack_err = engine.pack_u64le_coeffs(
        build_pack_u64_le_coeffs_params(PackU64LeCoeffsParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_pack_u64_le_coeffs_payload(&wrong_poly, PackU64LeCoeffsPayloadOverrides),
    );
    let packed = engine
        .pack_u64le_coeffs(
            build_pack_u64_le_coeffs_params(PackU64LeCoeffsParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_pack_u64_le_coeffs_payload(&poly, PackU64LeCoeffsPayloadOverrides),
        )
        .expect("pack_u64le_coeffs succeeds")
        .packed;
    let endian_err = engine
        .unpack_u64le_coeffs(
            build_unpack_u64_le_coeffs_params(UnpackU64LeCoeffsParamsOverrides {
                ring: Some(ring.clone()),
            }),
            build_unpack_u64_le_coeffs_payload(&unaligned, UnpackU64LeCoeffsPayloadOverrides),
        )
        .expect_err("unaligned slice must fail");
    let count_err = engine.unpack_u64le_coeffs(
        build_unpack_u64_le_coeffs_params(UnpackU64LeCoeffsParamsOverrides {
            ring: Some(ring.clone()),
        }),
        build_unpack_u64_le_coeffs_payload(&one_word, UnpackU64LeCoeffsPayloadOverrides),
    );
    let unpacked = engine
        .unpack_u64le_coeffs(
            build_unpack_u64_le_coeffs_params(UnpackU64LeCoeffsParamsOverrides {
                ring: Some(ring),
            }),
            build_unpack_u64_le_coeffs_payload(
                packed.le_bytes(),
                UnpackU64LeCoeffsPayloadOverrides,
            ),
        )
        .expect("unpack_u64le_coeffs succeeds")
        .polynomial;

    // Assert
    assert_eq!(
        pack_err,
        Err(LatticeRingError::RingDescriptorMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: E77_SET2_P,
            actual_degree: CyclotomicDegree::Subring128,
            actual_modulus: E77_SET2_Q2,
        })
    );
    let expected_inner = EndianBoundaryError::UnalignedCoefficientBytes {
        element_bytes: MERKLE_U64LE_BYTES,
        actual_bytes: 13,
    };
    assert_eq!(
        endian_err,
        LatticeRingError::EndianBoundary(expected_inner.clone())
    );
    assert_eq!(
        endian_err
            .source()
            .and_then(|s| s.downcast_ref::<EndianBoundaryError>()),
        Some(&expected_inner)
    );
    assert_eq!(
        count_err,
        Err(LatticeRingError::CoefficientCountMismatch {
            expected_count: RING_DEGREE_ZKP,
            actual_count: 1,
        })
    );
    assert_eq!(packed.le_bytes().len(), 1_024);
    assert_eq!(unpacked, poly);
} // u64le_packing_and_unpacking_delegate_bs33_checks_and_round_trip

/// Covers: CR-09@v2, E93@v2, BRANCH-BIT-PACK-RING-MISMATCH, BRANCH-BIT-PACK-WIDTH-OUT-OF-BOUNDS, BRANCH-BIT-PACK-SUCCESS, BRANCH-BIT-UNPACK-WIDTH-OUT-OF-BOUNDS, BRANCH-BIT-UNPACK-BYTE-LENGTH-MISMATCH, BRANCH-BIT-UNPACK-VALUE-OUT-OF-RANGE, BRANCH-BIT-UNPACK-SUCCESS
/// Contract: pack_bit_packed_polynomial and unpack_bit_packed_polynomial enforce ring matching, modulus_bits..=62 width, exact (d / 8) * bit_width length, and < p residues at lowest index.
/// Arrange: Subring128 ring (p = 3253, modulus_bits = 12, exact 192 bytes), mismatched ring (q_2 = 660061), under-width 11, over-width 63, and corrupted 12-bit entry 4095 >= 3253 at index 1.
/// Act: invoke unsigned bit-pack and unpack across all 5 refusal branches and valid 192-byte round trip.
/// Assert: every refusal returns its exact typed error and valid 192-byte packed output round-trips the polynomial identically.
#[test]
fn unsigned_bit_packing_and_unpacking_enforce_bounds_and_round_trip() {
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
    coeffs[0] = 1;
    coeffs[1] = 3_252;
    coeffs[127] = 2_047;
    let poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(ring.clone()),
        coefficients: Some(coeffs),
    });
    let wrong_poly = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring),
        coefficients: None,
    });

    // Act
    let ring_err = engine.pack_bit_packed_polynomial(
        build_pack_bit_packed_polynomial_params(PackBitPackedPolynomialParamsOverrides {
            ring: Some(ring.clone()),
            bit_width: Some(11),
        }),
        build_pack_bit_packed_polynomial_payload(
            &wrong_poly,
            PackBitPackedPolynomialPayloadOverrides,
        ),
    );
    let pack_width_err = engine.pack_bit_packed_polynomial(
        build_pack_bit_packed_polynomial_params(PackBitPackedPolynomialParamsOverrides {
            ring: Some(ring.clone()),
            bit_width: Some(11),
        }),
        build_pack_bit_packed_polynomial_payload(&poly, PackBitPackedPolynomialPayloadOverrides),
    );
    let packed = engine
        .pack_bit_packed_polynomial(
            build_pack_bit_packed_polynomial_params(PackBitPackedPolynomialParamsOverrides {
                ring: Some(ring.clone()),
                bit_width: Some(12),
            }),
            build_pack_bit_packed_polynomial_payload(
                &poly,
                PackBitPackedPolynomialPayloadOverrides,
            ),
        )
        .expect("12-bit pack succeeds")
        .bytes;
    let unpack_width_err = engine.unpack_bit_packed_polynomial(
        build_unpack_bit_packed_polynomial_params(UnpackBitPackedPolynomialParamsOverrides {
            ring: Some(ring.clone()),
            bit_width: Some(MAX_UNSIGNED_BIT_PACK_WIDTH + 1),
        }),
        build_unpack_bit_packed_polynomial_payload(
            &packed,
            UnpackBitPackedPolynomialPayloadOverrides,
        ),
    );
    let unpack_len_err = engine.unpack_bit_packed_polynomial(
        build_unpack_bit_packed_polynomial_params(UnpackBitPackedPolynomialParamsOverrides {
            ring: Some(ring.clone()),
            bit_width: Some(12),
        }),
        build_unpack_bit_packed_polynomial_payload(
            &packed[..191],
            UnpackBitPackedPolynomialPayloadOverrides,
        ),
    );
    let mut corrupt = packed.clone();
    // Index 0 occupies bits 0..12 (byte 0 + low 4 bits of byte 1 = 0x001). Index 1 occupies bits 12..24 (high 4 bits of byte 1 + byte 2). Set bits 12..24 to 0xFFF = 4095 >= 3253!
    corrupt[1] = (corrupt[1] & 0x0F) | 0xF0;
    corrupt[2] = 0xFF;
    corrupt[4] = 0xFF;
    corrupt[5] = 0xFF;
    let unpack_val_err = engine.unpack_bit_packed_polynomial(
        build_unpack_bit_packed_polynomial_params(UnpackBitPackedPolynomialParamsOverrides {
            ring: Some(ring.clone()),
            bit_width: Some(12),
        }),
        build_unpack_bit_packed_polynomial_payload(
            &corrupt,
            UnpackBitPackedPolynomialPayloadOverrides,
        ),
    );
    let unpacked = engine
        .unpack_bit_packed_polynomial(
            build_unpack_bit_packed_polynomial_params(UnpackBitPackedPolynomialParamsOverrides {
                ring: Some(ring),
                bit_width: Some(12),
            }),
            build_unpack_bit_packed_polynomial_payload(
                &packed,
                UnpackBitPackedPolynomialPayloadOverrides,
            ),
        )
        .expect("12-bit unpack succeeds")
        .polynomial;

    // Assert
    assert_eq!(packed.len(), 192);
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
        pack_width_err,
        Err(LatticeRingError::BitWidthOutOfBounds {
            min_bits: 12,
            max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH,
            actual_bits: 11,
        })
    );
    assert_eq!(
        unpack_width_err,
        Err(LatticeRingError::BitWidthOutOfBounds {
            min_bits: 12,
            max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH,
            actual_bits: MAX_UNSIGNED_BIT_PACK_WIDTH + 1,
        })
    );
    assert_eq!(
        unpack_len_err,
        Err(LatticeRingError::PackedByteLengthMismatch {
            expected_bytes: 192,
            actual_bytes: 191,
        })
    );
    assert_eq!(
        unpack_val_err,
        Err(LatticeRingError::BitPackedValueOutOfRange {
            index: 1,
            max_inclusive: E77_SET2_P - 1,
            actual_value: 4_095,
        })
    );
    assert_eq!(unpacked, poly);
} // unsigned_bit_packing_and_unpacking_enforce_bounds_and_round_trip
