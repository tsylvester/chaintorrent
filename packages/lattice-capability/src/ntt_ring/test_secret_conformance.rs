//! Unit tests proving biased signed bit-packing and constant-time zeroizing [`SecretWrapper`] vector
//! packing/unpacking branches of [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::interface::{
    CyclotomicDegree, LatticeRingError, MAX_MODULE_DIMENSION, MAX_SECRET_PACKED_BOUND,
    MAX_SIGNED_BIT_PACK_WIDTH, RING_DEGREE_ZKP,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{SignedPolynomialConstructorParamsOverrides, build_signed_polynomial};
use super::mock_ops::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};
use super::mock_packing::{
    PackSecretPolynomialsParamsOverrides, PackSecretPolynomialsPayloadOverrides,
    PackSignedBitPackedPolynomialParamsOverrides, PackSignedBitPackedPolynomialPayloadOverrides,
    UnpackSecretPolynomialsParamsOverrides, UnpackSecretPolynomialsPayloadOverrides,
    UnpackSignedBitPackedPolynomialParamsOverrides,
    UnpackSignedBitPackedPolynomialPayloadOverrides, build_pack_secret_polynomials_params,
    build_pack_secret_polynomials_payload, build_pack_signed_bit_packed_polynomial_params,
    build_pack_signed_bit_packed_polynomial_payload, build_unpack_secret_polynomials_params,
    build_unpack_secret_polynomials_payload, build_unpack_signed_bit_packed_polynomial_params,
    build_unpack_signed_bit_packed_polynomial_payload,
};

/// Covers: CR-09@v2, E93@v2, BRANCH-SIGNED-BIT-PACK-DEGREE-MISMATCH, BRANCH-SIGNED-BIT-PACK-BOUND-OUT-OF-BOUNDS, BRANCH-SIGNED-BIT-PACK-WIDTH-OUT-OF-BOUNDS, BRANCH-SIGNED-BIT-PACK-COEFF-OUT-OF-RANGE, BRANCH-SIGNED-BIT-PACK-SUCCESS, BRANCH-SIGNED-BIT-UNPACK-BOUND-OUT-OF-BOUNDS, BRANCH-SIGNED-BIT-UNPACK-WIDTH-OUT-OF-BOUNDS, BRANCH-SIGNED-BIT-UNPACK-BYTE-LENGTH-MISMATCH, BRANCH-SIGNED-BIT-UNPACK-VALUE-OUT-OF-RANGE, BRANCH-SIGNED-BIT-UNPACK-SUCCESS
/// Contract: pack_signed_bit_packed_polynomial and unpack_signed_bit_packed_polynomial enforce degree, bound, bit_width, exact byte length, and biased 0..=2*bound range, round-tripping signed polynomials losslessly.
/// Arrange: Subring128 signed polynomial in [-5, 5] (bound = 5, 2*bound = 10 -> required_bits = 4, 64 bytes), out-of-range coeff -6 at index 2, and corrupted biased nibble 13 > 10 at index 1.
/// Act: invoke signed bit-pack and unpack across all 8 refusal branches and valid round trip.
/// Assert: each refusal returns its exact typed error and lowest offending index, and valid 64-byte buffer round-trips [-5, 5, ...] identically.
#[test]
fn signed_bit_packing_and_unpacking_enforce_bounds_and_round_trip() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut valid_c = vec![0_i64; RING_DEGREE_ZKP];
    valid_c[0] = -5;
    valid_c[1] = 5;
    valid_c[127] = -3;
    let valid_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(valid_c),
    });
    let mut oob_c = vec![0_i64; RING_DEGREE_ZKP];
    oob_c[2] = -6;
    oob_c[7] = 9;
    let oob_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(oob_c),
    });

    // Act
    let pack_deg_err = engine.pack_signed_bit_packed_polynomial(
        build_pack_signed_bit_packed_polynomial_params(
            PackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(4),
            },
        ),
        build_pack_signed_bit_packed_polynomial_payload(
            &wrong_deg,
            PackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let pack_bound_err = engine.pack_signed_bit_packed_polynomial(
        build_pack_signed_bit_packed_polynomial_params(
            PackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(0),
                bit_width: Some(4),
            },
        ),
        build_pack_signed_bit_packed_polynomial_payload(
            &valid_poly,
            PackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let pack_width_err = engine.pack_signed_bit_packed_polynomial(
        build_pack_signed_bit_packed_polynomial_params(
            PackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(3),
            },
        ),
        build_pack_signed_bit_packed_polynomial_payload(
            &valid_poly,
            PackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let pack_coeff_err = engine.pack_signed_bit_packed_polynomial(
        build_pack_signed_bit_packed_polynomial_params(
            PackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(4),
            },
        ),
        build_pack_signed_bit_packed_polynomial_payload(
            &oob_poly,
            PackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let packed = engine
        .pack_signed_bit_packed_polynomial(
            build_pack_signed_bit_packed_polynomial_params(
                PackSignedBitPackedPolynomialParamsOverrides {
                    degree: Some(CyclotomicDegree::Subring128),
                    coefficient_bound: Some(5),
                    bit_width: Some(4),
                },
            ),
            build_pack_signed_bit_packed_polynomial_payload(
                &valid_poly,
                PackSignedBitPackedPolynomialPayloadOverrides,
            ),
        )
        .expect("valid signed bit-pack")
        .bytes;

    let unpack_bound_err = engine.unpack_signed_bit_packed_polynomial(
        build_unpack_signed_bit_packed_polynomial_params(
            UnpackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(MAX_SECRET_PACKED_BOUND + 1),
                bit_width: Some(4),
            },
        ),
        build_unpack_signed_bit_packed_polynomial_payload(
            &packed,
            UnpackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let unpack_width_err = engine.unpack_signed_bit_packed_polynomial(
        build_unpack_signed_bit_packed_polynomial_params(
            UnpackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(MAX_SIGNED_BIT_PACK_WIDTH + 1),
            },
        ),
        build_unpack_signed_bit_packed_polynomial_payload(
            &packed,
            UnpackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let unpack_len_err = engine.unpack_signed_bit_packed_polynomial(
        build_unpack_signed_bit_packed_polynomial_params(
            UnpackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(4),
            },
        ),
        build_unpack_signed_bit_packed_polynomial_payload(
            &packed[..63],
            UnpackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let mut corrupt_bytes = packed.clone();
    // Byte 0 holds nibble 0 (low 4 bits, index 0 = 0) and nibble 1 (high 4 bits, index 1). Set high nibble to 13 (> 10).
    corrupt_bytes[0] = (corrupt_bytes[0] & 0x0F) | (13_u8 << 4);
    corrupt_bytes[2] = 0xFF;
    let unpack_val_err = engine.unpack_signed_bit_packed_polynomial(
        build_unpack_signed_bit_packed_polynomial_params(
            UnpackSignedBitPackedPolynomialParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                bit_width: Some(4),
            },
        ),
        build_unpack_signed_bit_packed_polynomial_payload(
            &corrupt_bytes,
            UnpackSignedBitPackedPolynomialPayloadOverrides,
        ),
    );
    let unpacked = engine
        .unpack_signed_bit_packed_polynomial(
            build_unpack_signed_bit_packed_polynomial_params(
                UnpackSignedBitPackedPolynomialParamsOverrides {
                    degree: Some(CyclotomicDegree::Subring128),
                    coefficient_bound: Some(5),
                    bit_width: Some(4),
                },
            ),
            build_unpack_signed_bit_packed_polynomial_payload(
                &packed,
                UnpackSignedBitPackedPolynomialPayloadOverrides,
            ),
        )
        .expect("valid signed bit-unpack")
        .polynomial;

    // Assert
    assert_eq!(packed.len(), 64);
    assert_eq!(
        pack_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        pack_bound_err,
        Err(LatticeRingError::SecretBoundOutOfBounds {
            min_bound: 1,
            max_bound: MAX_SECRET_PACKED_BOUND,
            actual_bound: 0,
        })
    );
    assert_eq!(
        pack_width_err,
        Err(LatticeRingError::BitWidthOutOfBounds {
            min_bits: 4,
            max_bits: MAX_SIGNED_BIT_PACK_WIDTH,
            actual_bits: 3,
        })
    );
    assert_eq!(
        pack_coeff_err,
        Err(LatticeRingError::BitPackedValueOutOfRange {
            index: 2,
            max_inclusive: 5,
            actual_value: 6,
        })
    );
    assert_eq!(
        unpack_bound_err,
        Err(LatticeRingError::SecretBoundOutOfBounds {
            min_bound: 1,
            max_bound: MAX_SECRET_PACKED_BOUND,
            actual_bound: MAX_SECRET_PACKED_BOUND + 1,
        })
    );
    assert_eq!(
        unpack_width_err,
        Err(LatticeRingError::BitWidthOutOfBounds {
            min_bits: 4,
            max_bits: MAX_SIGNED_BIT_PACK_WIDTH,
            actual_bits: MAX_SIGNED_BIT_PACK_WIDTH + 1,
        })
    );
    assert_eq!(
        unpack_len_err,
        Err(LatticeRingError::PackedByteLengthMismatch {
            expected_bytes: 64,
            actual_bytes: 63,
        })
    );
    assert_eq!(
        unpack_val_err,
        Err(LatticeRingError::BitPackedValueOutOfRange {
            index: 1,
            max_inclusive: 10,
            actual_value: 13,
        })
    );
    assert_eq!(unpacked, valid_poly);
} // signed_bit_packing_and_unpacking_enforce_bounds_and_round_trip

/// Covers: CR-08@v2, CR-09@v2, E93@v2, BRANCH-PACK-SECRET-DIMENSION-OUT-OF-BOUNDS, BRANCH-PACK-SECRET-BOUND-OUT-OF-BOUNDS, BRANCH-PACK-SECRET-DEGREE-MISMATCH, BRANCH-PACK-SECRET-COEFF-OUT-OF-BOUNDS, BRANCH-PACK-SECRET-SUCCESS, BRANCH-UNPACK-SECRET-DIMENSION-OUT-OF-BOUNDS, BRANCH-UNPACK-SECRET-BOUND-OUT-OF-BOUNDS, BRANCH-UNPACK-SECRET-MATERIAL-KIND-MISMATCH, BRANCH-UNPACK-SECRET-BYTE-LENGTH-MISMATCH, BRANCH-UNPACK-SECRET-COEFF-OUT-OF-BOUNDS, BRANCH-UNPACK-SECRET-SUCCESS
/// Contract: pack_secret_polynomials and unpack_secret_polynomials enforce module dimensions, bounds, degrees, SecretMaterialKind, declared byte length, and constant-time lowest-coordinate secret coefficient bounds without leaking secret values.
/// Arrange: 2-element Subring128 secret vector in [-5, 5] (bound = 5, 128 bytes total under ProtocolWitness), out-of-bounds secret coeff -8 at (1, 3), and corrupted SecretWrapper carrying 0xFF nibbles (> 10).
/// Act: invoke pack_secret_polynomials and unpack_secret_polynomials across all 9 refusal branches and valid 2-polynomial round trip.
/// Assert: every refusal returns its exact secret-free LatticeRingError (omitting secret values) and valid SecretWrapper round-trips both secret polynomials identically.
#[test]
fn secret_wrapper_polynomial_packing_and_unpacking_enforce_constant_time_bounds_and_round_trip() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: None,
    });
    let mut s0_c = vec![0_i64; RING_DEGREE_ZKP];
    s0_c[0] = -5;
    s0_c[127] = 4;
    let mut s1_c = vec![0_i64; RING_DEGREE_ZKP];
    s1_c[1] = 5;
    s1_c[64] = -3;
    let s0 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(s0_c),
    });
    let s1 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(s1_c),
    });
    let mut bad_s1_c = vec![0_i64; RING_DEGREE_ZKP];
    bad_s1_c[3] = -8;
    bad_s1_c[9] = 11;
    let bad_s1 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(bad_s1_c),
    });
    let over_dim = vec![s0.clone(); MAX_MODULE_DIMENSION + 1];

    // Act
    let pack_dim_err = engine.pack_secret_polynomials(
        build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficient_bound: Some(5),
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_pack_secret_polynomials_payload(&[], PackSecretPolynomialsPayloadOverrides),
    );
    let pack_over_dim_err = engine.pack_secret_polynomials(
        build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficient_bound: Some(5),
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_pack_secret_polynomials_payload(&over_dim, PackSecretPolynomialsPayloadOverrides),
    );
    let pack_bound_err = engine.pack_secret_polynomials(
        build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficient_bound: Some(0),
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_pack_secret_polynomials_payload(
            std::slice::from_ref(&s0),
            PackSecretPolynomialsPayloadOverrides,
        ),
    );
    let pack_deg_err = engine.pack_secret_polynomials(
        build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficient_bound: Some(5),
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_pack_secret_polynomials_payload(
            &[s0.clone(), wrong_deg],
            PackSecretPolynomialsPayloadOverrides,
        ),
    );
    let pack_coeff_err = engine.pack_secret_polynomials(
        build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            coefficient_bound: Some(5),
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_pack_secret_polynomials_payload(
            &[s0.clone(), bad_s1],
            PackSecretPolynomialsPayloadOverrides,
        ),
    );
    let wrapper = engine
        .pack_secret_polynomials(
            build_pack_secret_polynomials_params(PackSecretPolynomialsParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                coefficient_bound: Some(5),
                material_kind: Some(SecretMaterialKind::ProtocolWitness),
            }),
            build_pack_secret_polynomials_payload(
                &[s0.clone(), s1.clone()],
                PackSecretPolynomialsPayloadOverrides,
            ),
        )
        .expect("secret vector packs cleanly")
        .secret_wrapper;

    let unpack_dim_err = engine.unpack_secret_polynomials(
        build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(0),
            coefficient_bound: Some(5),
            expected_material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_unpack_secret_polynomials_payload(&wrapper, UnpackSecretPolynomialsPayloadOverrides),
    );
    let unpack_bound_err = engine.unpack_secret_polynomials(
        build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(2),
            coefficient_bound: Some(MAX_SECRET_PACKED_BOUND + 1),
            expected_material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_unpack_secret_polynomials_payload(&wrapper, UnpackSecretPolynomialsPayloadOverrides),
    );
    let unpack_kind_err = engine.unpack_secret_polynomials(
        build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(2),
            coefficient_bound: Some(5),
            expected_material_kind: Some(SecretMaterialKind::IssuanceSecret),
        }),
        build_unpack_secret_polynomials_payload(&wrapper, UnpackSecretPolynomialsPayloadOverrides),
    );
    let unpack_len_err = engine.unpack_secret_polynomials(
        build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(1),
            coefficient_bound: Some(5),
            expected_material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_unpack_secret_polynomials_payload(&wrapper, UnpackSecretPolynomialsPayloadOverrides),
    );

    let mut corrupt_secret_bytes = wrapper.expose_secret_bytes().to_vec();
    // Polynomial 1 begins at byte 64. Byte 65 holds coefficients 2 and 3 of polynomial 1; set high nibble (coeff 3) to 15 > 10.
    corrupt_secret_bytes[65] = (corrupt_secret_bytes[65] & 0x0F) | 0xF0;
    corrupt_secret_bytes[70] = 0xFF;
    let corrupt_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 128,
        }),
        secret_bytes: Some(corrupt_secret_bytes),
    });
    let unpack_coeff_err = engine.unpack_secret_polynomials(
        build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            polynomial_count: Some(2),
            coefficient_bound: Some(5),
            expected_material_kind: Some(SecretMaterialKind::ProtocolWitness),
        }),
        build_unpack_secret_polynomials_payload(
            &corrupt_wrapper,
            UnpackSecretPolynomialsPayloadOverrides,
        ),
    );
    let unpacked = engine
        .unpack_secret_polynomials(
            build_unpack_secret_polynomials_params(UnpackSecretPolynomialsParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                polynomial_count: Some(2),
                coefficient_bound: Some(5),
                expected_material_kind: Some(SecretMaterialKind::ProtocolWitness),
            }),
            build_unpack_secret_polynomials_payload(
                &wrapper,
                UnpackSecretPolynomialsPayloadOverrides,
            ),
        )
        .expect("secret vector unpacks cleanly")
        .polynomials;

    // Assert
    assert_eq!(
        pack_dim_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        pack_over_dim_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: MAX_MODULE_DIMENSION + 1,
        })
    );
    assert_eq!(
        pack_bound_err,
        Err(LatticeRingError::SecretBoundOutOfBounds {
            min_bound: 1,
            max_bound: MAX_SECRET_PACKED_BOUND,
            actual_bound: 0,
        })
    );
    assert_eq!(
        pack_deg_err,
        Err(LatticeRingError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        pack_coeff_err,
        Err(LatticeRingError::SecretCoefficientOutOfBounds {
            polynomial_index: 1,
            coefficient_index: 3,
            max_abs_bound: 5,
        })
    );
    assert_eq!(
        unpack_dim_err,
        Err(LatticeRingError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: 0,
        })
    );
    assert_eq!(
        unpack_bound_err,
        Err(LatticeRingError::SecretBoundOutOfBounds {
            min_bound: 1,
            max_bound: MAX_SECRET_PACKED_BOUND,
            actual_bound: MAX_SECRET_PACKED_BOUND + 1,
        })
    );
    assert_eq!(
        unpack_kind_err,
        Err(LatticeRingError::SecretMaterialKindMismatch {
            expected_kind: SecretMaterialKind::IssuanceSecret,
            actual_kind: SecretMaterialKind::ProtocolWitness,
        })
    );
    assert_eq!(
        unpack_len_err,
        Err(LatticeRingError::PackedByteLengthMismatch {
            expected_bytes: 64,
            actual_bytes: 128,
        })
    );
    assert_eq!(
        unpack_coeff_err,
        Err(LatticeRingError::SecretCoefficientOutOfBounds {
            polynomial_index: 1,
            coefficient_index: 3,
            max_abs_bound: 5,
        })
    );
    assert_eq!(unpacked, vec![s0, s1]);
} // secret_wrapper_polynomial_packing_and_unpacking_enforce_constant_time_bounds_and_round_trip
