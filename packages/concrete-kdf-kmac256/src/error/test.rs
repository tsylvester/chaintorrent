//! Unit tests for closed `Kmac256ErrorDomain` and `Kmac256RefusalKind` spellings, nonzero wire codes, boundary admissions, `Kmac256IdentifierAdmissionError` diagnostics, and canonical `Ord` / `BTreeSet` ordering.

use std::collections::BTreeSet;
use std::error::Error;

use super::{Kmac256ErrorDomain, Kmac256IdentifierAdmissionError, Kmac256RefusalKind};

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-SPELLING
/// Contract: every closed variant of Kmac256ErrorDomain and Kmac256RefusalKind maps via name(self) to its distinct canonical lowercase snake-case static spelling.
/// Arrange: explicit (variant, expected_spelling) tables covering both Kmac256ErrorDomain variants and all seventeen Kmac256RefusalKind variants.
/// Act: evaluate name() across every variant and collect distinct spellings into BTreeSet collections.
/// Assert: every variant's name() equals its independent expected snake-case literal and both closed sets hold zero duplicate spellings.
#[test]
fn error_identifiers_map_every_variant_to_distinct_canonical_snake_case_spelling() {
    // Arrange
    let domain_expected = [
        (Kmac256ErrorDomain::Domain, "domain"),
        (Kmac256ErrorDomain::RefusalKind, "refusal_kind"),
    ];
    let refusal_expected = [
        (
            Kmac256RefusalKind::EmptyCustomization,
            "empty_customization",
        ),
        (
            Kmac256RefusalKind::CustomizationExceedsMaximum,
            "customization_exceeds_maximum",
        ),
        (
            Kmac256RefusalKind::NonCanonicalCustomizationAscii,
            "non_canonical_customization_ascii",
        ),
        (
            Kmac256RefusalKind::CustomizationPolicyMismatch,
            "customization_policy_mismatch",
        ),
        (
            Kmac256RefusalKind::ReservedCustomizationLabel,
            "reserved_customization_label",
        ),
        (
            Kmac256RefusalKind::OutputWidthBelowMinimum,
            "output_width_below_minimum",
        ),
        (
            Kmac256RefusalKind::OutputWidthExceedsMaximum,
            "output_width_exceeds_maximum",
        ),
        (
            Kmac256RefusalKind::OutputBitLengthOverflow,
            "output_bit_length_overflow",
        ),
        (
            Kmac256RefusalKind::OutputWidthFormMismatch,
            "output_width_form_mismatch",
        ),
        (
            Kmac256RefusalKind::KeyLengthOutOfBounds,
            "key_length_out_of_bounds",
        ),
        (
            Kmac256RefusalKind::KeyLengthFormMismatch,
            "key_length_form_mismatch",
        ),
        (
            Kmac256RefusalKind::EmptyRequiredContext,
            "empty_required_context",
        ),
        (
            Kmac256RefusalKind::ContextLengthExceedsMaximum,
            "context_length_exceeds_maximum",
        ),
        (Kmac256RefusalKind::InputDecode, "input_decode"),
        (Kmac256RefusalKind::TranscriptFraming, "transcript_framing"),
        (Kmac256RefusalKind::OutputEncode, "output_encode"),
        (Kmac256RefusalKind::Declaration, "declaration"),
    ];

    // Act
    let domain_names: Vec<_> = Kmac256ErrorDomain::ALL
        .into_iter()
        .map(|variant| (variant, variant.name()))
        .collect();
    let refusal_names: Vec<_> = Kmac256RefusalKind::ALL
        .into_iter()
        .map(|variant| (variant, variant.name()))
        .collect();
    let distinct_domain_names: BTreeSet<_> =
        domain_names.iter().map(|(_, spelling)| *spelling).collect();
    let distinct_refusal_names: BTreeSet<_> = refusal_names
        .iter()
        .map(|(_, spelling)| *spelling)
        .collect();

    // Assert
    assert_eq!(domain_names.as_slice(), domain_expected.as_slice());
    assert_eq!(refusal_names.as_slice(), refusal_expected.as_slice());
    assert_eq!(distinct_domain_names.len(), 2_usize);
    assert_eq!(distinct_refusal_names.len(), 17_usize);
} // error_identifiers_map_every_variant_to_distinct_canonical_snake_case_spelling

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-WIRE-CODE
/// Contract: every closed variant of Kmac256ErrorDomain (1_u8..=2_u8) and Kmac256RefusalKind (1_u8..=17_u8) maps via wire_code(self) to its distinct ascending nonzero u8 code, reserving 0_u8 outside ALL.
/// Arrange: Kmac256ErrorDomain::ALL paired with 1_u8..=2_u8 and Kmac256RefusalKind::ALL paired with 1_u8..=17_u8.
/// Act: project wire_code() over every variant in both ALL slices.
/// Assert: domain wire codes equal [1_u8, 2_u8], refusal-kind wire codes equal 1_u8..=17_u8 in ALL order, and 0_u8 is absent from both slices.
#[test]
fn error_identifiers_map_every_variant_to_distinct_ascending_nonzero_wire_code() {
    // Arrange
    let expected_domain_codes: Vec<u8> = (1_u8..=2_u8).collect();
    let expected_refusal_codes: Vec<u8> = (1_u8..=17_u8).collect();

    // Act
    let actual_domain_codes: Vec<u8> = Kmac256ErrorDomain::ALL
        .into_iter()
        .map(Kmac256ErrorDomain::wire_code)
        .collect();
    let actual_refusal_codes: Vec<u8> = Kmac256RefusalKind::ALL
        .into_iter()
        .map(Kmac256RefusalKind::wire_code)
        .collect();

    // Assert
    assert_eq!(actual_domain_codes, expected_domain_codes);
    assert_eq!(actual_refusal_codes, expected_refusal_codes);
    assert!(!actual_domain_codes.contains(&0_u8));
    assert!(!actual_refusal_codes.contains(&0_u8));
} // error_identifiers_map_every_variant_to_distinct_ascending_nonzero_wire_code

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: try_from_name and TryFrom<&str>::try_from admit every canonical spelling in Kmac256ErrorDomain::ALL and Kmac256RefusalKind::ALL back to its unique variant.
/// Arrange: explicit (spelling, expected_variant) pairs across Kmac256ErrorDomain and Kmac256RefusalKind.
/// Act: invoke try_from_name and TryFrom<&str>::try_from across every pair.
/// Assert: both entry points return Ok(expected_variant) for every canonical spelling.
#[test]
fn error_identifiers_admit_every_known_name_via_try_from_name_and_try_from_str() {
    // Arrange
    let domain_cases = [
        ("domain", Kmac256ErrorDomain::Domain),
        ("refusal_kind", Kmac256ErrorDomain::RefusalKind),
    ];
    let refusal_cases = [
        (
            "empty_customization",
            Kmac256RefusalKind::EmptyCustomization,
        ),
        (
            "customization_exceeds_maximum",
            Kmac256RefusalKind::CustomizationExceedsMaximum,
        ),
        (
            "non_canonical_customization_ascii",
            Kmac256RefusalKind::NonCanonicalCustomizationAscii,
        ),
        (
            "customization_policy_mismatch",
            Kmac256RefusalKind::CustomizationPolicyMismatch,
        ),
        (
            "reserved_customization_label",
            Kmac256RefusalKind::ReservedCustomizationLabel,
        ),
        (
            "output_width_below_minimum",
            Kmac256RefusalKind::OutputWidthBelowMinimum,
        ),
        (
            "output_width_exceeds_maximum",
            Kmac256RefusalKind::OutputWidthExceedsMaximum,
        ),
        (
            "output_bit_length_overflow",
            Kmac256RefusalKind::OutputBitLengthOverflow,
        ),
        (
            "output_width_form_mismatch",
            Kmac256RefusalKind::OutputWidthFormMismatch,
        ),
        (
            "key_length_out_of_bounds",
            Kmac256RefusalKind::KeyLengthOutOfBounds,
        ),
        (
            "key_length_form_mismatch",
            Kmac256RefusalKind::KeyLengthFormMismatch,
        ),
        (
            "empty_required_context",
            Kmac256RefusalKind::EmptyRequiredContext,
        ),
        (
            "context_length_exceeds_maximum",
            Kmac256RefusalKind::ContextLengthExceedsMaximum,
        ),
        ("input_decode", Kmac256RefusalKind::InputDecode),
        ("transcript_framing", Kmac256RefusalKind::TranscriptFraming),
        ("output_encode", Kmac256RefusalKind::OutputEncode),
        ("declaration", Kmac256RefusalKind::Declaration),
    ];

    // Act
    let domain_outcomes: Vec<_> = domain_cases
        .into_iter()
        .map(|(spelling, expected)| {
            (
                spelling,
                Kmac256ErrorDomain::try_from_name(spelling),
                Kmac256ErrorDomain::try_from(spelling),
                expected,
            )
        })
        .collect();
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(spelling, expected)| {
            (
                spelling,
                Kmac256RefusalKind::try_from_name(spelling),
                Kmac256RefusalKind::try_from(spelling),
                expected,
            )
        })
        .collect();

    // Assert
    for (spelling, by_fn, by_trait, expected) in domain_outcomes {
        assert_eq!(by_fn, Ok(expected), "domain try_from_name({spelling})");
        assert_eq!(by_trait, Ok(expected), "domain try_from({spelling})");
    }
    for (spelling, by_fn, by_trait, expected) in refusal_outcomes {
        assert_eq!(by_fn, Ok(expected), "refusal try_from_name({spelling})");
        assert_eq!(by_trait, Ok(expected), "refusal try_from({spelling})");
    }
} // error_identifiers_admit_every_known_name_via_try_from_name_and_try_from_str

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNRECOGNIZED-NAME
/// Contract: try_from_name and TryFrom<&str>::try_from fail closed with Kmac256IdentifierAdmissionError::UnrecognizedName when a boundary spelling is empty, uppercase, padded, or outside ALL.
/// Arrange: rejected boundary spellings ("", "DOMAIN", " domain ", "cause_kind", "Declaration", "blake3_keyed") alongside valid "domain" and "declaration" controls.
/// Act: evaluate try_from_name and TryFrom<&str>::try_from on both Kmac256ErrorDomain and Kmac256RefusalKind.
/// Assert: controls succeed while every unrecognized spelling returns Err(UnrecognizedName { domain, unrecognized_name }) carrying the exact domain and owned input string.
#[test]
fn error_identifiers_refuse_unrecognized_names_closed_at_boundary() {
    // Arrange
    let rejected_domain_names = ["", "DOMAIN", " domain ", "cause_kind"];
    let rejected_refusal_names = ["", "Declaration", " declaration", "blake3_keyed"];

    // Act
    let domain_control = Kmac256ErrorDomain::try_from_name("domain");
    let refusal_control = Kmac256RefusalKind::try_from_name("declaration");
    let domain_refusals: Vec<_> = rejected_domain_names
        .into_iter()
        .map(|candidate| {
            (
                candidate,
                Kmac256ErrorDomain::try_from_name(candidate),
                Kmac256ErrorDomain::try_from(candidate),
            )
        })
        .collect();
    let refusal_refusals: Vec<_> = rejected_refusal_names
        .into_iter()
        .map(|candidate| {
            (
                candidate,
                Kmac256RefusalKind::try_from_name(candidate),
                Kmac256RefusalKind::try_from(candidate),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_control, Ok(Kmac256ErrorDomain::Domain));
    assert_eq!(refusal_control, Ok(Kmac256RefusalKind::Declaration));
    for (candidate, by_fn, by_trait) in domain_refusals {
        let expected = Err(Kmac256IdentifierAdmissionError::UnrecognizedName {
            domain: Kmac256ErrorDomain::Domain,
            unrecognized_name: candidate.to_owned(),
        });
        assert_eq!(by_fn, expected, "domain try_from_name({candidate:?})");
        assert_eq!(by_trait, expected, "domain try_from({candidate:?})");
    }
    for (candidate, by_fn, by_trait) in refusal_refusals {
        let expected = Err(Kmac256IdentifierAdmissionError::UnrecognizedName {
            domain: Kmac256ErrorDomain::RefusalKind,
            unrecognized_name: candidate.to_owned(),
        });
        assert_eq!(by_fn, expected, "refusal try_from_name({candidate:?})");
        assert_eq!(by_trait, expected, "refusal try_from({candidate:?})");
    }
} // error_identifiers_refuse_unrecognized_names_closed_at_boundary

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8>::try_from admit every declared nonzero wire code in Kmac256ErrorDomain (1..=2) and Kmac256RefusalKind (1..=17) back to its unique variant.
/// Arrange: (1_u8..=2_u8) zipped with Kmac256ErrorDomain::ALL and (1_u8..=17_u8) zipped with Kmac256RefusalKind::ALL.
/// Act: invoke try_from_wire_code and TryFrom<u8>::try_from across every nonzero code.
/// Assert: both entry points return Ok(expected_variant) for every declared code.
#[test]
fn error_identifiers_admit_every_known_wire_code_via_try_from_wire_code_and_try_from_u8() {
    // Arrange
    let domain_cases: Vec<_> = (1_u8..=2_u8).zip(Kmac256ErrorDomain::ALL).collect();
    let refusal_cases: Vec<_> = (1_u8..=17_u8).zip(Kmac256RefusalKind::ALL).collect();

    // Act
    let domain_outcomes: Vec<_> = domain_cases
        .into_iter()
        .map(|(code, expected)| {
            (
                code,
                Kmac256ErrorDomain::try_from_wire_code(code),
                Kmac256ErrorDomain::try_from(code),
                expected,
            )
        })
        .collect();
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(code, expected)| {
            (
                code,
                Kmac256RefusalKind::try_from_wire_code(code),
                Kmac256RefusalKind::try_from(code),
                expected,
            )
        })
        .collect();

    // Assert
    for (code, by_fn, by_trait, expected) in domain_outcomes {
        assert_eq!(by_fn, Ok(expected), "domain code {code}");
        assert_eq!(by_trait, Ok(expected), "domain TryFrom<u8> code {code}");
    }
    for (code, by_fn, by_trait, expected) in refusal_outcomes {
        assert_eq!(by_fn, Ok(expected), "refusal code {code}");
        assert_eq!(by_trait, Ok(expected), "refusal TryFrom<u8> code {code}");
    }
} // error_identifiers_admit_every_known_wire_code_via_try_from_wire_code_and_try_from_u8

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-INVALID-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8>::try_from refuse reserved 0_u8 and out-of-range u8 wire codes with Kmac256IdentifierAdmissionError::InvalidWireCode.
/// Arrange: invalid domain codes [0_u8, 3_u8, u8::MAX] and invalid refusal-kind codes [0_u8, 18_u8, u8::MAX] alongside valid 2_u8 and 17_u8 controls.
/// Act: evaluate try_from_wire_code and TryFrom<u8>::try_from across all invalid and control codes.
/// Assert: controls succeed while 0_u8 and out-of-range codes return Err(InvalidWireCode { domain, wire_code }).
#[test]
fn error_identifiers_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let invalid_domain_codes = [0_u8, 3_u8, u8::MAX];
    let invalid_refusal_codes = [0_u8, 18_u8, u8::MAX];

    // Act
    let domain_control = Kmac256ErrorDomain::try_from_wire_code(2_u8);
    let refusal_control = Kmac256RefusalKind::try_from_wire_code(17_u8);
    let domain_refusals: Vec<_> = invalid_domain_codes
        .into_iter()
        .map(|code| {
            (
                code,
                Kmac256ErrorDomain::try_from_wire_code(code),
                Kmac256ErrorDomain::try_from(code),
            )
        })
        .collect();
    let refusal_refusals: Vec<_> = invalid_refusal_codes
        .into_iter()
        .map(|code| {
            (
                code,
                Kmac256RefusalKind::try_from_wire_code(code),
                Kmac256RefusalKind::try_from(code),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_control, Ok(Kmac256ErrorDomain::RefusalKind));
    assert_eq!(refusal_control, Ok(Kmac256RefusalKind::Declaration));
    for (code, by_fn, by_trait) in domain_refusals {
        let expected = Err(Kmac256IdentifierAdmissionError::InvalidWireCode {
            domain: Kmac256ErrorDomain::Domain,
            wire_code: code,
        });
        assert_eq!(by_fn, expected, "domain invalid code {code}");
        assert_eq!(by_trait, expected, "domain TryFrom<u8> invalid code {code}");
    }
    for (code, by_fn, by_trait) in refusal_refusals {
        let expected = Err(Kmac256IdentifierAdmissionError::InvalidWireCode {
            domain: Kmac256ErrorDomain::RefusalKind,
            wire_code: code,
        });
        assert_eq!(by_fn, expected, "refusal invalid code {code}");
        assert_eq!(
            by_trait, expected,
            "refusal TryFrom<u8> invalid code {code}"
        );
    }
} // error_identifiers_refuse_zero_and_out_of_range_wire_codes

/// Covers: CR-05@v2, BRANCH-IDENTIFIER-ADMISSION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Kmac256IdentifierAdmissionError formats deterministic secret-free diagnostics from domain.name() and the rejected boundary spelling or numeric wire_code without Debug identifier text, reports None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: UnrecognizedName and InvalidWireCode instances across Kmac256ErrorDomain::Domain and Kmac256ErrorDomain::RefusalKind plus a Send + Sync + 'static trait witness.
/// Act: format all four error instances through Display and query Error::source.
/// Assert: each rendered string contains its canonical domain spelling and rejected spelling or numeric wire code, omits PascalCase Debug variant names, and returns None from Error::source.
#[test]
fn identifier_admission_error_formats_secret_free_display_and_reports_no_source() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<Kmac256IdentifierAdmissionError>();
    let domain_name_err = Kmac256IdentifierAdmissionError::UnrecognizedName {
        domain: Kmac256ErrorDomain::Domain,
        unrecognized_name: "foreign_domain".to_owned(),
    };
    let refusal_name_err = Kmac256IdentifierAdmissionError::UnrecognizedName {
        domain: Kmac256ErrorDomain::RefusalKind,
        unrecognized_name: "foreign_refusal".to_owned(),
    };
    let domain_code_err = Kmac256IdentifierAdmissionError::InvalidWireCode {
        domain: Kmac256ErrorDomain::Domain,
        wire_code: 0_u8,
    };
    let refusal_code_err = Kmac256IdentifierAdmissionError::InvalidWireCode {
        domain: Kmac256ErrorDomain::RefusalKind,
        wire_code: 99_u8,
    };

    // Act
    let domain_name_rendered = domain_name_err.to_string();
    let refusal_name_rendered = refusal_name_err.to_string();
    let domain_code_rendered = domain_code_err.to_string();
    let refusal_code_rendered = refusal_code_err.to_string();

    // Assert
    assert!(domain_name_rendered.contains("domain"));
    assert!(domain_name_rendered.contains("foreign_domain"));
    assert!(!domain_name_rendered.contains("UnrecognizedName"));
    assert!(refusal_name_rendered.contains("refusal_kind"));
    assert!(refusal_name_rendered.contains("foreign_refusal"));
    assert!(!refusal_name_rendered.contains("RefusalKind"));
    assert!(domain_code_rendered.contains("domain"));
    assert!(domain_code_rendered.contains('0'));
    assert!(!domain_code_rendered.contains("InvalidWireCode"));
    assert!(refusal_code_rendered.contains("refusal_kind"));
    assert!(refusal_code_rendered.contains("99"));
    assert!(!refusal_code_rendered.contains("RefusalKind"));
    assert!(domain_name_err.source().is_none());
    assert!(refusal_name_err.source().is_none());
    assert!(domain_code_err.source().is_none());
    assert!(refusal_code_err.source().is_none());
} // identifier_admission_error_formats_secret_free_display_and_reports_no_source

/// Covers: CR-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived PartialOrd and Ord on Kmac256ErrorDomain and Kmac256RefusalKind order every closed set strictly ascending in declaration and wire_code order matching ALL, producing reproducible BTreeSet iteration order.
/// Arrange: Kmac256ErrorDomain::ALL and Kmac256RefusalKind::ALL alongside reversed and duplicated insertion sequences.
/// Act: evaluate adjacent pairwise Ord/wire_code ordering over both ALL slices and collect reversed/duplicated sequences into BTreeSet collections.
/// Assert: every adjacent pair in ALL satisfies lhs < rhs and lhs.wire_code() < rhs.wire_code(), and BTreeSet iteration deduplicates and matches ALL exactly.
#[test]
fn closed_identifier_sets_order_strictly_ascending_under_ord_and_btreeset() {
    // Arrange
    let reversed_domains = [
        Kmac256ErrorDomain::RefusalKind,
        Kmac256ErrorDomain::Domain,
        Kmac256ErrorDomain::RefusalKind,
    ];
    let mut reversed_refusals: Vec<_> = Kmac256RefusalKind::ALL.into_iter().rev().collect();
    reversed_refusals.extend_from_slice(&Kmac256RefusalKind::ALL);

    // Act
    let domain_pairs_ascending = Kmac256ErrorDomain::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    let refusal_pairs_ascending = Kmac256RefusalKind::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    let domain_set: Vec<_> = reversed_domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let refusal_set: Vec<_> = reversed_refusals
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(domain_pairs_ascending);
    assert!(refusal_pairs_ascending);
    assert_eq!(domain_set.as_slice(), Kmac256ErrorDomain::ALL.as_slice());
    assert_eq!(refusal_set.as_slice(), Kmac256RefusalKind::ALL.as_slice());
} // closed_identifier_sets_order_strictly_ascending_under_ord_and_btreeset
