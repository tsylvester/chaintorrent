//! Unit tests for `ScalarFieldModulusId`, `HashToScalarAlgorithmId`, and owned bounds/mode constants.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use super::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, DOMAIN_PAYLOAD_MODE_RAW_BYTES,
    DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, HashToScalarAlgorithmId,
    MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, MAX_SCALAR_HASH_PAYLOAD_BYTES, SCALAR_FIELD_BYTE_LENGTH,
    ScalarFieldModulusId, ScalarHashError,
};

/// Covers: CR-08, CR-10, BRANCH-MODULUS-ID-NAME
/// Contract: every closed ScalarFieldModulusId variant in ScalarFieldModulusId::ALL maps to its unique canonical lowercase ASCII spelling.
/// Arrange: the closed ScalarFieldModulusId::ALL array alongside domain-envelope bounds and mode constants.
/// Act: project ScalarFieldModulusId::name across all variants in ScalarFieldModulusId::ALL.
/// Assert: ordered spellings equal ["bn254_scalar_field", "bls12_381_scalar_field"], both spellings are distinct, and owned width/bound/mode constants match declared literals.
#[test]
fn scalar_field_modulus_id_name_maps_all_variants_to_distinct_canonical_spellings() {
    // Arrange
    let all_moduli = ScalarFieldModulusId::ALL;

    // Act
    let spellings: Vec<&'static str> = all_moduli
        .iter()
        .copied()
        .map(ScalarFieldModulusId::name)
        .collect();
    let unique: BTreeSet<&'static str> = spellings.iter().copied().collect();

    // Assert
    assert_eq!(
        spellings,
        vec!["bn254_scalar_field", "bls12_381_scalar_field"]
    );
    assert_eq!(unique.len(), 2);
    assert_eq!(SCALAR_FIELD_BYTE_LENGTH, 32);
    assert_eq!(MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, 128);
    assert_eq!(MAX_SCALAR_HASH_PAYLOAD_BYTES, 1_048_576);
    assert_eq!(DOMAIN_PAYLOAD_MODE_RAW_BYTES, 0x00_u8);
    assert_eq!(DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, 0x01_u8);
} // scalar_field_modulus_id_name_maps_all_variants_to_distinct_canonical_spellings

/// Covers: CR-08, CR-10, BRANCH-MODULUS-ID-ADMIT-KNOWN, BRANCH-MODULUS-ID-ADMIT-UNKNOWN
/// Contract: ScalarFieldModulusId::try_from_name and TryFrom<&str> admit closed spellings and refuse unknown boundary text with UnknownModulusName.
/// Arrange: table of known canonical spellings and unrecognized uppercase, other-curve, and empty boundary strings.
/// Act: evaluate ScalarFieldModulusId::try_from_name and ScalarFieldModulusId::try_from per table row.
/// Assert: each row matches its exact Ok(ScalarFieldModulusId) or Err(ScalarHashError::UnknownModulusName) outcome.
#[test]
fn scalar_field_modulus_id_try_from_name_admits_known_and_refuses_unknown_spellings() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        raw_name: &'static str,
        expected: Result<ScalarFieldModulusId, ScalarHashError>,
    }
    let cases = [
        Case {
            case_name: "bn254_known_spelling",
            branch_tag: "BRANCH-MODULUS-ID-ADMIT-KNOWN",
            raw_name: "bn254_scalar_field",
            expected: Ok(ScalarFieldModulusId::Bn254),
        },
        Case {
            case_name: "bls12_381_known_spelling",
            branch_tag: "BRANCH-MODULUS-ID-ADMIT-KNOWN",
            raw_name: "bls12_381_scalar_field",
            expected: Ok(ScalarFieldModulusId::Bls12381),
        },
        Case {
            case_name: "uppercase_bn254_refused",
            branch_tag: "BRANCH-MODULUS-ID-ADMIT-UNKNOWN",
            raw_name: "BN254_SCALAR_FIELD",
            expected: Err(ScalarHashError::UnknownModulusName {
                unrecognized_name: String::from("BN254_SCALAR_FIELD"),
            }),
        },
        Case {
            case_name: "unlisted_curve_refused",
            branch_tag: "BRANCH-MODULUS-ID-ADMIT-UNKNOWN",
            raw_name: "secp256k1_scalar_field",
            expected: Err(ScalarHashError::UnknownModulusName {
                unrecognized_name: String::from("secp256k1_scalar_field"),
            }),
        },
        Case {
            case_name: "empty_name_refused",
            branch_tag: "BRANCH-MODULUS-ID-ADMIT-UNKNOWN",
            raw_name: "",
            expected: Err(ScalarHashError::UnknownModulusName {
                unrecognized_name: String::new(),
            }),
        },
    ];

    // Act & Assert
    for case in cases {
        let case_name = case.case_name;
        let branch_tag = case.branch_tag;
        // Act
        let via_method = ScalarFieldModulusId::try_from_name(case.raw_name);
        let via_try_from = ScalarFieldModulusId::try_from(case.raw_name);

        // Assert
        assert_eq!(via_method, case.expected, "{case_name} ({branch_tag})");
        assert_eq!(via_try_from, case.expected, "{case_name} ({branch_tag})");
    }
} // scalar_field_modulus_id_try_from_name_admits_known_and_refuses_unknown_spellings

/// Covers: CR-08, CR-10, BRANCH-MODULUS-ID-BE-BYTES, BRANCH-MODULUS-ID-BIT-LENGTH
/// Contract: ScalarFieldModulusId::modulus_be_bytes and modulus_bit_length project exact 32-byte big-endian prime orders and bit lengths (254 and 255).
/// Arrange: table pairing Bn254 and Bls12381 with independent 32-byte prime-modulus literals and exact bit widths.
/// Act: query modulus_be_bytes and modulus_bit_length on each closed ScalarFieldModulusId variant.
/// Assert: returned byte arrays equal the exact BN254 and BLS12-381 prime orders and bit lengths equal 254_u16 and 255_u16.
#[test]
fn scalar_field_modulus_id_projects_exact_prime_order_bytes_and_bit_lengths() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        expected_bytes: [u8; 32],
        expected_bits: u16,
    }
    let cases = [
        Case {
            case_name: "bn254_prime_modulus_and_254_bits",
            branch_tag: "BRANCH-MODULUS-ID-BE-BYTES / BRANCH-MODULUS-ID-BIT-LENGTH",
            modulus_id: ScalarFieldModulusId::Bn254,
            expected_bytes: [
                0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81,
                0x58, 0x5D, 0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93,
                0xF0, 0x00, 0x00, 0x01,
            ],
            expected_bits: 254_u16,
        },
        Case {
            case_name: "bls12_381_prime_modulus_and_255_bits",
            branch_tag: "BRANCH-MODULUS-ID-BE-BYTES / BRANCH-MODULUS-ID-BIT-LENGTH",
            modulus_id: ScalarFieldModulusId::Bls12381,
            expected_bytes: [
                0x73, 0xED, 0xA7, 0x53, 0x29, 0x9D, 0x7D, 0x48, 0x33, 0x39, 0xD8, 0x08, 0x09, 0xA1,
                0xD8, 0x05, 0x53, 0xBD, 0xA4, 0x02, 0xFF, 0xFE, 0x5B, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF,
                0x00, 0x00, 0x00, 0x01,
            ],
            expected_bits: 255_u16,
        },
    ];

    // Act & Assert
    for case in cases {
        let case_name = case.case_name;
        let branch_tag = case.branch_tag;
        // Act
        let actual_bytes = case.modulus_id.modulus_be_bytes();
        let actual_bits = case.modulus_id.modulus_bit_length();

        // Assert
        assert_eq!(
            actual_bytes, case.expected_bytes,
            "{case_name} ({branch_tag})"
        );
        assert_eq!(
            actual_bits, case.expected_bits,
            "{case_name} ({branch_tag})"
        );
    }
    assert_eq!(
        ScalarFieldModulusId::Bn254.modulus_be_bytes(),
        BN254_SCALAR_MODULUS_BE
    );
    assert_eq!(
        ScalarFieldModulusId::Bls12381.modulus_be_bytes(),
        BLS12_381_SCALAR_MODULUS_BE
    );
} // scalar_field_modulus_id_projects_exact_prime_order_bytes_and_bit_lengths

/// Covers: CR-08, CR-10, BRANCH-ALGORITHM-ID-NAME, BRANCH-ALGORITHM-ID-WIRE-CODE
/// Contract: HashToScalarAlgorithmId::name and wire_code map every variant in HashToScalarAlgorithmId::ALL to distinct canonical spellings and non-zero u8 tags.
/// Arrange: table of all closed HashToScalarAlgorithmId::ALL variants with expected lowercase spellings and non-zero wire codes.
/// Act: evaluate HashToScalarAlgorithmId::name and HashToScalarAlgorithmId::wire_code on each variant.
/// Assert: Keccak256 maps to ("keccak256_mod_order", 0x01) and CShake256Wide maps to ("cshake256_wide_mod_order", 0x02) with all names and wire codes distinct and non-zero.
#[test]
fn hash_to_scalar_algorithm_id_projects_distinct_canonical_names_and_nonzero_wire_codes() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        algorithm_id: HashToScalarAlgorithmId,
        expected_name: &'static str,
        expected_wire_code: u8,
    }
    let cases = [
        Case {
            case_name: "keccak256_name_and_wire_code",
            branch_tag: "BRANCH-ALGORITHM-ID-NAME / BRANCH-ALGORITHM-ID-WIRE-CODE",
            algorithm_id: HashToScalarAlgorithmId::Keccak256,
            expected_name: "keccak256_mod_order",
            expected_wire_code: 0x01_u8,
        },
        Case {
            case_name: "cshake256_wide_name_and_wire_code",
            branch_tag: "BRANCH-ALGORITHM-ID-NAME / BRANCH-ALGORITHM-ID-WIRE-CODE",
            algorithm_id: HashToScalarAlgorithmId::CShake256Wide,
            expected_name: "cshake256_wide_mod_order",
            expected_wire_code: 0x02_u8,
        },
    ];

    // Act
    let all_names: BTreeSet<&'static str> = HashToScalarAlgorithmId::ALL
        .iter()
        .copied()
        .map(HashToScalarAlgorithmId::name)
        .collect();
    let all_codes: BTreeSet<u8> = HashToScalarAlgorithmId::ALL
        .iter()
        .copied()
        .map(HashToScalarAlgorithmId::wire_code)
        .collect();

    // Assert
    assert_eq!(all_names.len(), 2);
    assert_eq!(all_codes.len(), 2);
    assert!(!all_codes.contains(&0_u8));
    for case in cases {
        let case_name = case.case_name;
        let branch_tag = case.branch_tag;
        assert_eq!(
            case.algorithm_id.name(),
            case.expected_name,
            "{case_name} ({branch_tag})"
        );
        assert_eq!(
            case.algorithm_id.wire_code(),
            case.expected_wire_code,
            "{case_name} ({branch_tag})"
        );
    }
} // hash_to_scalar_algorithm_id_projects_distinct_canonical_names_and_nonzero_wire_codes

/// Covers: CR-08, CR-10, BRANCH-ALGORITHM-ID-ADMIT-KNOWN-NAME, BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-NAME
/// Contract: HashToScalarAlgorithmId::try_from_name and TryFrom<&str> admit closed spellings and refuse unknown boundary names with UnknownAlgorithmName.
/// Arrange: table of known canonical algorithm names and unrecognized uppercase, unlisted-digest, and empty strings.
/// Act: evaluate HashToScalarAlgorithmId::try_from_name and HashToScalarAlgorithmId::try_from per row.
/// Assert: every row matches its exact Ok(HashToScalarAlgorithmId) or Err(ScalarHashError::UnknownAlgorithmName) outcome.
#[test]
fn hash_to_scalar_algorithm_id_try_from_name_admits_known_and_refuses_unknown_names() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        raw_name: &'static str,
        expected: Result<HashToScalarAlgorithmId, ScalarHashError>,
    }
    let cases = [
        Case {
            case_name: "keccak256_known_name",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-KNOWN-NAME",
            raw_name: "keccak256_mod_order",
            expected: Ok(HashToScalarAlgorithmId::Keccak256),
        },
        Case {
            case_name: "cshake256_wide_known_name",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-KNOWN-NAME",
            raw_name: "cshake256_wide_mod_order",
            expected: Ok(HashToScalarAlgorithmId::CShake256Wide),
        },
        Case {
            case_name: "uppercase_keccak_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-NAME",
            raw_name: "KECCAK256_MOD_ORDER",
            expected: Err(ScalarHashError::UnknownAlgorithmName {
                unrecognized_name: String::from("KECCAK256_MOD_ORDER"),
            }),
        },
        Case {
            case_name: "sha256_unlisted_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-NAME",
            raw_name: "sha256_mod_order",
            expected: Err(ScalarHashError::UnknownAlgorithmName {
                unrecognized_name: String::from("sha256_mod_order"),
            }),
        },
        Case {
            case_name: "empty_algorithm_name_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-NAME",
            raw_name: "",
            expected: Err(ScalarHashError::UnknownAlgorithmName {
                unrecognized_name: String::new(),
            }),
        },
    ];

    // Act & Assert
    for case in cases {
        let case_name = case.case_name;
        let branch_tag = case.branch_tag;
        // Act
        let via_method = HashToScalarAlgorithmId::try_from_name(case.raw_name);
        let via_try_from = HashToScalarAlgorithmId::try_from(case.raw_name);

        // Assert
        assert_eq!(via_method, case.expected, "{case_name} ({branch_tag})");
        assert_eq!(via_try_from, case.expected, "{case_name} ({branch_tag})");
    }
} // hash_to_scalar_algorithm_id_try_from_name_admits_known_and_refuses_unknown_names

/// Covers: CR-08, CR-10, BRANCH-ALGORITHM-ID-ADMIT-KNOWN-WIRE-CODE, BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-WIRE-CODE
/// Contract: HashToScalarAlgorithmId::try_from_wire_code and TryFrom<u8> admit 0x01 and 0x02 and refuse unpopulated wire codes including 0x00 with UnknownAlgorithmWireCode.
/// Arrange: table of known wire tags (0x01, 0x02) and unpopulated tags (0x00, 0x03, 0xFF).
/// Act: evaluate HashToScalarAlgorithmId::try_from_wire_code and HashToScalarAlgorithmId::try_from per row.
/// Assert: known tags return Ok(Keccak256) and Ok(CShake256Wide); unpopulated tags return Err(ScalarHashError::UnknownAlgorithmWireCode).
#[test]
fn hash_to_scalar_algorithm_id_try_from_wire_code_admits_known_and_refuses_unknown_codes() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        wire_code: u8,
        expected: Result<HashToScalarAlgorithmId, ScalarHashError>,
    }
    let cases = [
        Case {
            case_name: "wire_0x01_keccak256",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-KNOWN-WIRE-CODE",
            wire_code: 0x01_u8,
            expected: Ok(HashToScalarAlgorithmId::Keccak256),
        },
        Case {
            case_name: "wire_0x02_cshake256_wide",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-KNOWN-WIRE-CODE",
            wire_code: 0x02_u8,
            expected: Ok(HashToScalarAlgorithmId::CShake256Wide),
        },
        Case {
            case_name: "wire_0x00_zero_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-WIRE-CODE",
            wire_code: 0x00_u8,
            expected: Err(ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0x00_u8 }),
        },
        Case {
            case_name: "wire_0x03_unassigned_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-WIRE-CODE",
            wire_code: 0x03_u8,
            expected: Err(ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0x03_u8 }),
        },
        Case {
            case_name: "wire_0xff_max_refused",
            branch_tag: "BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-WIRE-CODE",
            wire_code: 0xFF_u8,
            expected: Err(ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0xFF_u8 }),
        },
    ];

    // Act & Assert
    for case in cases {
        let case_name = case.case_name;
        let branch_tag = case.branch_tag;
        // Act
        let via_method = HashToScalarAlgorithmId::try_from_wire_code(case.wire_code);
        let via_try_from = HashToScalarAlgorithmId::try_from(case.wire_code);

        // Assert
        assert_eq!(via_method, case.expected, "{case_name} ({branch_tag})");
        assert_eq!(via_try_from, case.expected, "{case_name} ({branch_tag})");
    }
} // hash_to_scalar_algorithm_id_try_from_wire_code_admits_known_and_refuses_unknown_codes

/// Covers: CR-08, CR-10, BRANCH-CLOSED-SET-ORDER
/// Contract: ScalarFieldModulusId, HashToScalarAlgorithmId, and ScalarHashConformanceCheck derive total Ord matching their ALL slices and ascending wire_code order.
/// Arrange: ALL slices of ScalarFieldModulusId, HashToScalarAlgorithmId, and ScalarHashConformanceCheck.
/// Act: verify strict ascending Ord windows (and ascending wire_code on HashToScalarAlgorithmId) and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::ScalarHashConformanceCheck;

    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_ord(&ScalarFieldModulusId::ALL);
    assert_ord(&HashToScalarAlgorithmId::ALL);
    assert!(
        HashToScalarAlgorithmId::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert_ord(&ScalarHashConformanceCheck::ALL);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
