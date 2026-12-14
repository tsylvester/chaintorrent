//! Unit tests proving `SourceGroupEncodingFormat`, `PairingGroupIdentifier`, `ScalarZeroPolicy`, and `IdentityPointPolicy` spelling, tag, and `from_name` contracts for [`super`].

use super::interface::{
    IdentityPointPolicy, PairingCapabilityError, PairingGroupIdentifier, PairingIdentifierDomain,
    ScalarZeroPolicy, SourceGroupEncodingFormat,
};

struct PolicySpellingAndTagCase<T> {
    case_name: &'static str,
    branch_tag: &'static str,
    variant: T,
    expected_name: &'static str,
    expected_tag: u8,
}

struct EvaluatedSpellingAndTagCase {
    case_name: &'static str,
    branch_tag: &'static str,
    actual_name: &'static str,
    expected_name: &'static str,
    actual_tag: u8,
    expected_tag: u8,
}

struct PolicyFromNameCase<T> {
    case_name: &'static str,
    branch_tag: &'static str,
    raw_name: &'static str,
    expected: Result<T, PairingCapabilityError>,
}

struct EvaluatedFromNameCase<T> {
    case_name: &'static str,
    branch_tag: &'static str,
    actual: Result<T, PairingCapabilityError>,
    expected: Result<T, PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG, BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED, BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED
/// Contract: SourceGroupEncodingFormat, PairingGroupIdentifier, ScalarZeroPolicy, and IdentityPointPolicy map variants to canonical spellings/tags, admit valid names, and refuse unknown names with domain-specific UnrecognizedIdentifier.
/// Arrange: table-driven spelling/tag and from_name cases covering all closed variants and valid/invalid boundary text across SourceGroupEncodingFormat, PairingGroupIdentifier, ScalarZeroPolicy, and IdentityPointPolicy.
/// Act: evaluate name(), tag(), and from_name() across every staged case row.
/// Assert: every variant returns its independent canonical spelling and nonzero tag (1 or 2), valid names round-trip, and invalid names return UnrecognizedIdentifier for their exact domain.
#[test]
fn policy_and_format_identifiers_enforce_spellings_tags_and_domain_tagged_from_name() {
    // Arrange
    let format_spelling_cases = [
        PolicySpellingAndTagCase {
            case_name: "format_evm_precompile",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: SourceGroupEncodingFormat::EvmPrecompile,
            expected_name: "evm_precompile",
            expected_tag: 1_u8,
        },
        PolicySpellingAndTagCase {
            case_name: "format_compressed",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: SourceGroupEncodingFormat::Compressed,
            expected_name: "compressed",
            expected_tag: 2_u8,
        },
    ];
    let group_spelling_cases = [
        PolicySpellingAndTagCase {
            case_name: "group_g1",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: PairingGroupIdentifier::G1,
            expected_name: "g1",
            expected_tag: 1_u8,
        },
        PolicySpellingAndTagCase {
            case_name: "group_g2",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: PairingGroupIdentifier::G2,
            expected_name: "g2",
            expected_tag: 2_u8,
        },
    ];
    let scalar_zero_spelling_cases = [
        PolicySpellingAndTagCase {
            case_name: "scalar_zero_allow",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: ScalarZeroPolicy::Allow,
            expected_name: "allow_zero",
            expected_tag: 1_u8,
        },
        PolicySpellingAndTagCase {
            case_name: "scalar_zero_reject",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: ScalarZeroPolicy::Reject,
            expected_name: "require_non_zero",
            expected_tag: 2_u8,
        },
    ];
    let identity_point_spelling_cases = [
        PolicySpellingAndTagCase {
            case_name: "identity_point_allow",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: IdentityPointPolicy::Allow,
            expected_name: "allow_identity",
            expected_tag: 1_u8,
        },
        PolicySpellingAndTagCase {
            case_name: "identity_point_reject",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG",
            variant: IdentityPointPolicy::Reject,
            expected_name: "reject_identity",
            expected_tag: 2_u8,
        },
    ];
    let format_from_name_cases = [
        PolicyFromNameCase {
            case_name: "admit_evm_precompile",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "evm_precompile",
            expected: Ok(SourceGroupEncodingFormat::EvmPrecompile),
        },
        PolicyFromNameCase {
            case_name: "admit_compressed",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "compressed",
            expected: Ok(SourceGroupEncodingFormat::Compressed),
        },
        PolicyFromNameCase {
            case_name: "refuse_format",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED",
            raw_name: "uncompressed_raw",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::SourceGroupEncodingFormat,
            }),
        },
    ];
    let group_from_name_cases = [
        PolicyFromNameCase {
            case_name: "admit_g1",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "g1",
            expected: Ok(PairingGroupIdentifier::G1),
        },
        PolicyFromNameCase {
            case_name: "admit_g2",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "g2",
            expected: Ok(PairingGroupIdentifier::G2),
        },
        PolicyFromNameCase {
            case_name: "refuse_group",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED",
            raw_name: "gt",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Group,
            }),
        },
    ];
    let scalar_zero_from_name_cases = [
        PolicyFromNameCase {
            case_name: "admit_allow_zero",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "allow_zero",
            expected: Ok(ScalarZeroPolicy::Allow),
        },
        PolicyFromNameCase {
            case_name: "admit_require_non_zero",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "require_non_zero",
            expected: Ok(ScalarZeroPolicy::Reject),
        },
        PolicyFromNameCase {
            case_name: "refuse_scalar_zero_policy",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED",
            raw_name: "zero_optional",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::ScalarZeroPolicy,
            }),
        },
    ];
    let identity_point_from_name_cases = [
        PolicyFromNameCase {
            case_name: "admit_allow_identity",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "allow_identity",
            expected: Ok(IdentityPointPolicy::Allow),
        },
        PolicyFromNameCase {
            case_name: "admit_reject_identity",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED",
            raw_name: "reject_identity",
            expected: Ok(IdentityPointPolicy::Reject),
        },
        PolicyFromNameCase {
            case_name: "refuse_identity_point_policy",
            branch_tag: "BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED",
            raw_name: "skip_identity",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::IdentityPointPolicy,
            }),
        },
    ];

    // Act
    let evaluated_spelling_cases: Vec<EvaluatedSpellingAndTagCase> =
        format_spelling_cases
            .into_iter()
            .map(|case| EvaluatedSpellingAndTagCase {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                actual_name: case.variant.name(),
                expected_name: case.expected_name,
                actual_tag: case.variant.tag(),
                expected_tag: case.expected_tag,
            })
            .chain(
                group_spelling_cases
                    .into_iter()
                    .map(|case| EvaluatedSpellingAndTagCase {
                        case_name: case.case_name,
                        branch_tag: case.branch_tag,
                        actual_name: case.variant.name(),
                        expected_name: case.expected_name,
                        actual_tag: case.variant.tag(),
                        expected_tag: case.expected_tag,
                    }),
            )
            .chain(
                scalar_zero_spelling_cases
                    .into_iter()
                    .map(|case| EvaluatedSpellingAndTagCase {
                        case_name: case.case_name,
                        branch_tag: case.branch_tag,
                        actual_name: case.variant.name(),
                        expected_name: case.expected_name,
                        actual_tag: case.variant.tag(),
                        expected_tag: case.expected_tag,
                    }),
            )
            .chain(identity_point_spelling_cases.into_iter().map(|case| {
                EvaluatedSpellingAndTagCase {
                    case_name: case.case_name,
                    branch_tag: case.branch_tag,
                    actual_name: case.variant.name(),
                    expected_name: case.expected_name,
                    actual_tag: case.variant.tag(),
                    expected_tag: case.expected_tag,
                }
            }))
            .collect();
    let format_from_name_outcomes = format_from_name_cases.map(|case| EvaluatedFromNameCase {
        case_name: case.case_name,
        branch_tag: case.branch_tag,
        actual: SourceGroupEncodingFormat::from_name(case.raw_name),
        expected: case.expected,
    });
    let group_from_name_outcomes = group_from_name_cases.map(|case| EvaluatedFromNameCase {
        case_name: case.case_name,
        branch_tag: case.branch_tag,
        actual: PairingGroupIdentifier::from_name(case.raw_name),
        expected: case.expected,
    });
    let scalar_zero_from_name_outcomes =
        scalar_zero_from_name_cases.map(|case| EvaluatedFromNameCase {
            case_name: case.case_name,
            branch_tag: case.branch_tag,
            actual: ScalarZeroPolicy::from_name(case.raw_name),
            expected: case.expected,
        });
    let identity_point_from_name_outcomes =
        identity_point_from_name_cases.map(|case| EvaluatedFromNameCase {
            case_name: case.case_name,
            branch_tag: case.branch_tag,
            actual: IdentityPointPolicy::from_name(case.raw_name),
            expected: case.expected,
        });

    // Assert
    for outcome in evaluated_spelling_cases {
        let case_name = outcome.case_name;
        assert_eq!(
            outcome.actual_name, outcome.expected_name,
            "{case_name} ({})",
            outcome.branch_tag
        );
        assert_eq!(
            outcome.actual_tag, outcome.expected_tag,
            "{case_name} ({})",
            outcome.branch_tag
        );
        assert_ne!(
            outcome.actual_tag, 0_u8,
            "{case_name} ({})",
            outcome.branch_tag
        );
    }
    for outcome in format_from_name_outcomes {
        let case_name = outcome.case_name;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({})",
            outcome.branch_tag
        );
    }
    for outcome in group_from_name_outcomes {
        let case_name = outcome.case_name;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({})",
            outcome.branch_tag
        );
    }
    for outcome in scalar_zero_from_name_outcomes {
        let case_name = outcome.case_name;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({})",
            outcome.branch_tag
        );
    }
    for outcome in identity_point_from_name_outcomes {
        let case_name = outcome.case_name;
        assert_eq!(
            outcome.actual, outcome.expected,
            "{case_name} ({})",
            outcome.branch_tag
        );
    }
} // policy_and_format_identifiers_enforce_spellings_tags_and_domain_tagged_from_name
