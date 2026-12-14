//! Unit tests for `ScalarHashDomainTag`, `ScalarFieldElement`, and `ScalarHashError`.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use canonical_codec::field_frame::CanonicalCodecError;

use super::{
    ScalarFieldElement, ScalarFieldElementConstructorParams,
    ScalarFieldElementConstructorParamsOverrides, ScalarFieldModulusId, ScalarHashDomainTag,
    ScalarHashDomainTagConstructorParams, ScalarHashDomainTagConstructorParamsOverrides,
    ScalarHashDomainTagTryNewReturn, ScalarHashError,
    build_scalar_field_element_constructor_params, build_scalar_hash_domain_tag_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, CR-10, BRANCH-DOMAIN-TAG-LENGTH-OUT-OF-BOUNDS, BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII
/// Contract: ScalarHashDomainTag::try_new refuses lengths outside 1..=128 ahead of ASCII checks and halts at the lowest byte index outside 0x21..=0x7E.
/// Arrange: table of built ScalarHashDomainTagConstructorParams fixtures covering 0-byte empty tag, 129-byte space-filled tag, NUL 0x00, US 0x1F, ASCII space 0x20 ahead of DEL 0x7F, DEL 0x7F, and multi-byte UTF-8 non-ASCII.
/// Act: invoke ScalarHashDomainTag::try_new on each row's built ScalarHashDomainTagConstructorParams fixture.
/// Assert: length violations return Err(ScalarHashError::DomainTagLengthOutOfBounds) with min_bytes 1 and max_bytes 128 ahead of ASCII checks, and invalid bytes return Err(ScalarHashError::DomainTagInvalidAsciiByte) at the lowest offending index.
#[test]
fn scalar_hash_domain_tag_try_new_refuses_out_of_bounds_lengths_and_lowest_index_invalid_ascii() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        params: ScalarHashDomainTagConstructorParams,
        expected_error: ScalarHashError,
    }
    let cases = [
        Case {
            case_name: "empty_zero_length_tag",
            branch_tag: "BRANCH-DOMAIN-TAG-LENGTH-OUT-OF-BOUNDS",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::new()),
                },
            ),
            expected_error: ScalarHashError::DomainTagLengthOutOfBounds {
                min_bytes: 1,
                max_bytes: 128,
                actual_bytes: 0,
            },
        },
        Case {
            case_name: "over_max_129_spaces_checked_before_ascii",
            branch_tag: "BRANCH-DOMAIN-TAG-LENGTH-OUT-OF-BOUNDS",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(" ".repeat(129)),
                },
            ),
            expected_error: ScalarHashError::DomainTagLengthOutOfBounds {
                min_bytes: 1,
                max_bytes: 128,
                actual_bytes: 129,
            },
        },
        Case {
            case_name: "nul_byte_at_index_zero",
            branch_tag: "BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("\0ct/v1")),
                },
            ),
            expected_error: ScalarHashError::DomainTagInvalidAsciiByte {
                index: 0,
                invalid_byte: 0x00_u8,
            },
        },
        Case {
            case_name: "control_0x20_minus_one_at_index_one",
            branch_tag: "BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("a\x1fb")),
                },
            ),
            expected_error: ScalarHashError::DomainTagInvalidAsciiByte {
                index: 1,
                invalid_byte: 0x1F_u8,
            },
        },
        Case {
            case_name: "ascii_space_0x20_halts_ahead_of_later_del",
            branch_tag: "BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct v1\x7f")),
                },
            ),
            expected_error: ScalarHashError::DomainTagInvalidAsciiByte {
                index: 2,
                invalid_byte: 0x20_u8,
            },
        },
        Case {
            case_name: "ascii_del_0x7f_at_index_four",
            branch_tag: "BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/1\x7f!")),
                },
            ),
            expected_error: ScalarHashError::DomainTagInvalidAsciiByte {
                index: 4,
                invalid_byte: 0x7F_u8,
            },
        },
        Case {
            case_name: "multibyte_utf8_reports_lowest_leading_byte",
            branch_tag: "BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII",
            params: build_scalar_hash_domain_tag_constructor_params(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/π")),
                },
            ),
            expected_error: ScalarHashError::DomainTagInvalidAsciiByte {
                index: 3,
                invalid_byte: 0xCF_u8,
            },
        },
    ];

    // Act
    let outcomes: Vec<(
        &'static str,
        &'static str,
        ScalarHashDomainTagTryNewReturn,
        ScalarHashError,
    )> = cases
        .into_iter()
        .map(|case| {
            let outcome = ScalarHashDomainTag::try_new(case.params);
            (
                case.case_name,
                case.branch_tag,
                outcome,
                case.expected_error,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected_error) in outcomes {
        assert_eq!(outcome, Err(expected_error), "{case_name} ({branch_tag})");
    }
} // scalar_hash_domain_tag_try_new_refuses_out_of_bounds_lengths_and_lowest_index_invalid_ascii

/// Covers: CR-08, CR-10, BRANCH-DOMAIN-TAG-VALID
/// Contract: ScalarHashDomainTag::try_new admits 1..=128 visible printable ASCII bytes 0x21..=0x7E and preserves exact str, byte slice, and byte length projections.
/// Arrange: 1-byte lower ASCII boundary "!" (0x21), 128-byte upper ASCII boundary "~" * 128 (0x7E), and hierarchical protocol domain tag.
/// Act: construct ScalarHashDomainTag via ScalarHashDomainTag::try_new for each boundary and interior string.
/// Assert: each returns Ok(ScalarHashDomainTag) with as_str(), as_bytes(), and byte_len() matching independent literal expectations.
#[test]
fn scalar_hash_domain_tag_try_new_admits_visible_ascii_boundaries_and_projects_accessors() {
    // Arrange
    let max_tilde = "~".repeat(128);
    let min_params = build_scalar_hash_domain_tag_constructor_params(
        ScalarHashDomainTagConstructorParamsOverrides {
            tag: Some(String::from("!")),
        },
    );
    let max_params = build_scalar_hash_domain_tag_constructor_params(
        ScalarHashDomainTagConstructorParamsOverrides {
            tag: Some(max_tilde),
        },
    );
    let interior_params = build_scalar_hash_domain_tag_constructor_params(
        ScalarHashDomainTagConstructorParamsOverrides {
            tag: Some(String::from("chaintorrent:v1/alt-d_transcript.0")),
        },
    );

    // Act
    let min_outcome = ScalarHashDomainTag::try_new(min_params);
    let max_outcome = ScalarHashDomainTag::try_new(max_params);
    let interior_outcome = ScalarHashDomainTag::try_new(interior_params);

    // Assert
    let min_tag = min_outcome.expect("1-byte '!' is valid");
    let max_tag = max_outcome.expect("128-byte '~' is valid");
    let interior_tag = interior_outcome.expect("hierarchical visible ASCII is valid");
    assert_eq!(min_tag.as_str(), "!");
    assert_eq!(min_tag.as_bytes(), &[0x21_u8]);
    assert_eq!(min_tag.byte_len(), 1);
    assert_eq!(
        max_tag.as_str(),
        "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    );
    assert_eq!(max_tag.as_bytes(), &[0x7E_u8; 128]);
    assert_eq!(max_tag.byte_len(), 128);
    assert_eq!(interior_tag.as_str(), "chaintorrent:v1/alt-d_transcript.0");
    assert_eq!(
        interior_tag.as_bytes(),
        b"chaintorrent:v1/alt-d_transcript.0"
    );
    assert_eq!(interior_tag.byte_len(), 34);
} // scalar_hash_domain_tag_try_new_admits_visible_ascii_boundaries_and_projects_accessors

/// Covers: CR-08, CR-10, BRANCH-SCALAR-ELEMENT-NOT-REDUCED
/// Contract: ScalarFieldElement::try_new refuses 32-byte big-endian values equal to or greater than params.modulus_id.modulus_be_bytes() with ScalarBytesNotReduced.
/// Arrange: table of built ScalarFieldElementConstructorParams fixtures covering exact r_BN254, r_BN254 + 1, [0x50; 32] under Bn254 (valid under Bls12381), exact r_BLS12_381, and [0xFF; 32] under Bls12381.
/// Act: invoke ScalarFieldElement::try_new on each row's built ScalarFieldElementConstructorParams fixture.
/// Assert: every unreduced representation returns Err(ScalarHashError::ScalarBytesNotReduced { modulus_id }) naming the requested modulus.
#[test]
fn scalar_field_element_try_new_refuses_unreduced_bytes_at_or_above_modulus() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        params: ScalarFieldElementConstructorParams,
        expected_error: ScalarHashError,
    }
    let bn254_r: [u8; 32] = [
        0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58,
        0x5D, 0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00,
        0x00, 0x01,
    ];
    let bn254_r_plus_one: [u8; 32] = [
        0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58,
        0x5D, 0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00,
        0x00, 0x02,
    ];
    let bls12_381_r: [u8; 32] = [
        0x73, 0xED, 0xA7, 0x53, 0x29, 0x9D, 0x7D, 0x48, 0x33, 0x39, 0xD8, 0x08, 0x09, 0xA1, 0xD8,
        0x05, 0x53, 0xBD, 0xA4, 0x02, 0xFF, 0xFE, 0x5B, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
        0x00, 0x01,
    ];
    let cases = [
        Case {
            case_name: "bn254_exact_modulus_r",
            branch_tag: "BRANCH-SCALAR-ELEMENT-NOT-REDUCED",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(bn254_r),
                },
            ),
            expected_error: ScalarHashError::ScalarBytesNotReduced {
                modulus_id: ScalarFieldModulusId::Bn254,
            },
        },
        Case {
            case_name: "bn254_modulus_plus_one",
            branch_tag: "BRANCH-SCALAR-ELEMENT-NOT-REDUCED",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(bn254_r_plus_one),
                },
            ),
            expected_error: ScalarHashError::ScalarBytesNotReduced {
                modulus_id: ScalarFieldModulusId::Bn254,
            },
        },
        Case {
            case_name: "between_bn254_and_bls12_381_refused_for_bn254",
            branch_tag: "BRANCH-SCALAR-ELEMENT-NOT-REDUCED",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([0x50_u8; 32]),
                },
            ),
            expected_error: ScalarHashError::ScalarBytesNotReduced {
                modulus_id: ScalarFieldModulusId::Bn254,
            },
        },
        Case {
            case_name: "bls12_381_exact_modulus_r",
            branch_tag: "BRANCH-SCALAR-ELEMENT-NOT-REDUCED",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(bls12_381_r),
                },
            ),
            expected_error: ScalarHashError::ScalarBytesNotReduced {
                modulus_id: ScalarFieldModulusId::Bls12381,
            },
        },
        Case {
            case_name: "bls12_381_all_0xff",
            branch_tag: "BRANCH-SCALAR-ELEMENT-NOT-REDUCED",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([0xFF_u8; 32]),
                },
            ),
            expected_error: ScalarHashError::ScalarBytesNotReduced {
                modulus_id: ScalarFieldModulusId::Bls12381,
            },
        },
    ];

    // Act
    let outcomes = cases
        .into_iter()
        .map(|case| {
            let outcome = ScalarFieldElement::try_new(case.params);
            (
                case.case_name,
                case.branch_tag,
                outcome,
                case.expected_error,
            )
        })
        .collect::<Vec<_>>();

    // Assert
    for (case_name, branch_tag, outcome, expected_error) in outcomes {
        assert_eq!(outcome, Err(expected_error), "{case_name} ({branch_tag})");
    }
} // scalar_field_element_try_new_refuses_unreduced_bytes_at_or_above_modulus

/// Covers: CR-08, CR-10, BRANCH-SCALAR-ELEMENT-VALID, BRANCH-SCALAR-ELEMENT-ZERO, BRANCH-SCALAR-ELEMENT-NONZERO
/// Contract: ScalarFieldElement::try_new admits [0, r) canonical values and ScalarFieldElement::is_zero distinguishes [0_u8; 32] from non-zero elements.
/// Arrange: table of built ScalarFieldElementConstructorParams fixtures covering additive identity 0, LSB 1, MSB-only non-zero, r - 1 for Bn254 and Bls12381, and r_BN254 admitted under Bls12381.
/// Act: construct each ScalarFieldElement via ScalarFieldElement::try_new and project modulus_id(), as_be_bytes(), and is_zero().
/// Assert: every case returns Ok((expected_modulus_id, expected_bytes, expected_is_zero)) with is_zero() true iff all 32 bytes are 0x00.
#[test]
fn scalar_field_element_try_new_admits_reduced_values_and_identifies_zero_vs_nonzero() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        params: ScalarFieldElementConstructorParams,
        expected_modulus_id: ScalarFieldModulusId,
        expected_bytes: [u8; 32],
        expected_is_zero: bool,
    }
    let one_be: [u8; 32] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01,
    ];
    let high_byte_only: [u8; 32] = [
        0x2F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    let bn254_max: [u8; 32] = [
        0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58,
        0x5D, 0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00,
        0x00, 0x00,
    ];
    let bls_max: [u8; 32] = [
        0x73, 0xED, 0xA7, 0x53, 0x29, 0x9D, 0x7D, 0x48, 0x33, 0x39, 0xD8, 0x08, 0x09, 0xA1, 0xD8,
        0x05, 0x53, 0xBD, 0xA4, 0x02, 0xFF, 0xFE, 0x5B, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
        0x00, 0x00,
    ];
    let bn254_r: [u8; 32] = [
        0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58,
        0x5D, 0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00,
        0x00, 0x01,
    ];

    let cases = [
        Case {
            case_name: "bn254_additive_identity_zero",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-ZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([0_u8; 32]),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bn254,
            expected_bytes: [0_u8; 32],
            expected_is_zero: true,
        },
        Case {
            case_name: "bls12_381_additive_identity_zero",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-ZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([0_u8; 32]),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bls12381,
            expected_bytes: [0_u8; 32],
            expected_is_zero: true,
        },
        Case {
            case_name: "bn254_lsb_one_nonzero",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-NONZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(one_be),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bn254,
            expected_bytes: one_be,
            expected_is_zero: false,
        },
        Case {
            case_name: "bn254_msb_only_nonzero",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-NONZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(high_byte_only),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bn254,
            expected_bytes: high_byte_only,
            expected_is_zero: false,
        },
        Case {
            case_name: "bn254_upper_boundary_r_minus_one",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-NONZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(bn254_max),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bn254,
            expected_bytes: bn254_max,
            expected_is_zero: false,
        },
        Case {
            case_name: "bls12_381_upper_boundary_r_minus_one",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-NONZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(bls_max),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bls12381,
            expected_bytes: bls_max,
            expected_is_zero: false,
        },
        Case {
            case_name: "bn254_modulus_admitted_under_wider_bls12_381",
            branch_tag: "BRANCH-SCALAR-ELEMENT-VALID / BRANCH-SCALAR-ELEMENT-NONZERO",
            params: build_scalar_field_element_constructor_params(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(bn254_r),
                },
            ),
            expected_modulus_id: ScalarFieldModulusId::Bls12381,
            expected_bytes: bn254_r,
            expected_is_zero: false,
        },
    ];

    // Act
    let outcomes = cases
        .into_iter()
        .map(|case| {
            let outcome = ScalarFieldElement::try_new(case.params).map(|element| {
                (
                    element.modulus_id(),
                    *element.as_be_bytes(),
                    element.is_zero(),
                )
            });
            (
                case.case_name,
                case.branch_tag,
                outcome,
                (
                    case.expected_modulus_id,
                    case.expected_bytes,
                    case.expected_is_zero,
                ),
            )
        })
        .collect::<Vec<_>>();

    // Assert
    for (case_name, branch_tag, outcome, expected) in outcomes {
        assert_eq!(outcome, Ok(expected), "{case_name} ({branch_tag})");
    }
} // scalar_field_element_try_new_admits_reduced_values_and_identifies_zero_vs_nonzero

/// Covers: CR-08, CR-10
/// Contract: ScalarHashError is Send + Sync + 'static, formats secret-free diagnostics across all eight variants, and exposes CanonicalCodecError via Error::source.
/// Arrange: all eight ScalarHashError variants including CanonicalCodecError::FieldCountMismatch.
/// Act: format each variant via Display, inspect Error::source, and convert CanonicalCodecError via From.
/// Assert: ScalarHashError is Send + Sync + 'static, every non-codec Display string is non-empty with source() None, and CanonicalCodec Display contains "field count mismatch" and downcasts Error::source to the exact inner CanonicalCodecError.
#[test]
fn scalar_hash_error_formats_all_variants_and_preserves_canonical_codec_error_source() {
    // Arrange
    let inner_codec_error = CanonicalCodecError::FieldCountMismatch {
        expected_fields: 3,
        actual_fields: 1,
    };
    let non_codec_variants = [
        ScalarHashError::UnknownModulusName {
            unrecognized_name: String::from("bad_mod"),
        },
        ScalarHashError::UnknownAlgorithmName {
            unrecognized_name: String::from("bad_alg"),
        },
        ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0xEE_u8 },
        ScalarHashError::DomainTagLengthOutOfBounds {
            min_bytes: 1,
            max_bytes: 128,
            actual_bytes: 0,
        },
        ScalarHashError::DomainTagInvalidAsciiByte {
            index: 2,
            invalid_byte: 0x20_u8,
        },
        ScalarHashError::ScalarBytesNotReduced {
            modulus_id: ScalarFieldModulusId::Bn254,
        },
        ScalarHashError::PayloadBytesExceedMax {
            max_bytes: 1_048_576,
            actual_bytes: 1_048_577,
        },
    ];

    // Act
    let non_codec_projections: Vec<(String, bool)> = non_codec_variants
        .iter()
        .map(|variant| (variant.to_string(), variant.source().is_none()))
        .collect();
    let wrapped = ScalarHashError::from(inner_codec_error);
    let wrapped_display = wrapped.to_string();
    let recovered_source = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());

    // Assert
    assert_send_sync_static::<ScalarHashError>();
    for (display_text, has_no_source) in &non_codec_projections {
        assert!(!display_text.is_empty());
        assert!(*has_no_source);
    }
    assert!(wrapped_display.contains("field count mismatch"));
    assert_eq!(
        recovered_source,
        Some(&CanonicalCodecError::FieldCountMismatch {
            expected_fields: 3,
            actual_fields: 1,
        })
    );
} // scalar_hash_error_formats_all_variants_and_preserves_canonical_codec_error_source
