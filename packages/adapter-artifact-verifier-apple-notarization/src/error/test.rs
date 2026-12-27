//! Unit tests for closed-set ordering, identifier admission, category dispositions, and thread-safety bounds in [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition,
};

use super::{
    AppleNotarizationErrorAdmissionError, AppleNotarizationErrorDomain,
    AppleNotarizationFailureCategory, AppleNotarizationVerifierError,
    AppleNotarizationVerifierErrorParams, AppleNotarizationVerifierErrorTicketSplit,
    SecurityFrameworkFailureReason,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-CLOSED-SET-ORDER
// Contract: All closed error identifier enums satisfy strictly ascending Ord and wire_code order matching ALL and BTreeSet iteration, and thread-safe error types are Send + Sync + 'static.
// Arrange: ALL slices for AppleNotarizationErrorDomain, AppleNotarizationFailureCategory, and SecurityFrameworkFailureReason.
// Act: insert each ALL slice into a BTreeSet, inspect adjacent Ord/wire_code pairs, and assert Send + Sync + 'static bounds.
// Assert: BTreeSet iteration equals ALL verbatim, every wire_code is nonzero and strictly ascending, and all error envelope types satisfy Send + Sync + 'static.
#[test]
fn closed_set_order_matches_all_and_ascending_wire_codes() {
    // Arrange
    let domains = AppleNotarizationErrorDomain::ALL;
    let categories = AppleNotarizationFailureCategory::ALL;
    let reasons = SecurityFrameworkFailureReason::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let category_set: Vec<_> = categories
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reason_set: Vec<_> = reasons
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_send_sync_static::<AppleNotarizationVerifierError>();
    assert_send_sync_static::<AppleNotarizationVerifierErrorParams>();
    assert_send_sync_static::<AppleNotarizationVerifierErrorTicketSplit>();
    assert_send_sync_static::<AppleNotarizationErrorAdmissionError>();

    // Assert
    assert_eq!(domain_set, domains);
    assert_eq!(category_set, categories);
    assert_eq!(reason_set, reasons);
    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in categories.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in reasons.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN
// Contract: Every closed identifier variant maps to its exact canonical snake-case spelling and nonzero u8 wire code and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
// Arrange: expected (variant, spelling, wire_code) tables for all three closed identifier enums.
// Act: query name() and wire_code() and round-trip through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
// Assert: every spelling, wire code, and round-trip admission equals the declared table exactly.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes() {
    // Arrange
    let expected_domains = [
        (AppleNotarizationErrorDomain::Domain, "domain", 1_u8),
        (
            AppleNotarizationErrorDomain::FailureCategory,
            "failure_category",
            2_u8,
        ),
        (
            AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
            "security_framework_failure_reason",
            3_u8,
        ),
    ];
    let expected_categories = [
        (
            AppleNotarizationFailureCategory::ArtifactIntegrity,
            "artifact_integrity",
            1_u8,
        ),
        (
            AppleNotarizationFailureCategory::PlatformCompatibility,
            "platform_compatibility",
            2_u8,
        ),
        (
            AppleNotarizationFailureCategory::SignerLifecycle,
            "signer_lifecycle",
            3_u8,
        ),
        (
            AppleNotarizationFailureCategory::NotarizationTrust,
            "notarization_trust",
            4_u8,
        ),
        (
            AppleNotarizationFailureCategory::BoundaryContract,
            "boundary_contract",
            5_u8,
        ),
        (
            AppleNotarizationFailureCategory::HostSecurityFramework,
            "host_security_framework",
            6_u8,
        ),
    ];
    let expected_reasons = [
        (
            SecurityFrameworkFailureReason::CodeSignatureApiRejected,
            "code_signature_api_rejected",
            1_u8,
        ),
        (
            SecurityFrameworkFailureReason::NotarizationTicketApiRejected,
            "notarization_ticket_api_rejected",
            2_u8,
        ),
        (
            SecurityFrameworkFailureReason::TrustEvaluationUnavailable,
            "trust_evaluation_unavailable",
            3_u8,
        ),
        (
            SecurityFrameworkFailureReason::VerificationDeadlineExceeded,
            "verification_deadline_exceeded",
            4_u8,
        ),
    ];

    // Act
    let domain_results: Vec<_> = expected_domains
        .iter()
        .map(|&(v, name, code)| {
            (
                v.name(),
                v.wire_code(),
                AppleNotarizationErrorDomain::try_from_name(name),
                AppleNotarizationErrorDomain::try_from(name),
                AppleNotarizationErrorDomain::try_from_wire_code(code),
                AppleNotarizationErrorDomain::try_from(code),
            )
        })
        .collect();
    let category_results: Vec<_> = expected_categories
        .iter()
        .map(|&(v, name, code)| {
            (
                v.name(),
                v.wire_code(),
                AppleNotarizationFailureCategory::try_from_name(name),
                AppleNotarizationFailureCategory::try_from(name),
                AppleNotarizationFailureCategory::try_from_wire_code(code),
                AppleNotarizationFailureCategory::try_from(code),
            )
        })
        .collect();
    let reason_results: Vec<_> = expected_reasons
        .iter()
        .map(|&(v, name, code)| {
            (
                v.name(),
                v.wire_code(),
                SecurityFrameworkFailureReason::try_from_name(name),
                SecurityFrameworkFailureReason::try_from(name),
                SecurityFrameworkFailureReason::try_from_wire_code(code),
                SecurityFrameworkFailureReason::try_from(code),
            )
        })
        .collect();

    // Assert
    for ((expected, name, code), actual) in expected_domains.into_iter().zip(domain_results) {
        assert_eq!(actual.0, name);
        assert_eq!(actual.1, code);
        assert_eq!(actual.2, Ok(expected));
        assert_eq!(actual.3, Ok(expected));
        assert_eq!(actual.4, Ok(expected));
        assert_eq!(actual.5, Ok(expected));
    }
    for ((expected, name, code), actual) in expected_categories.into_iter().zip(category_results) {
        assert_eq!(actual.0, name);
        assert_eq!(actual.1, code);
        assert_eq!(actual.2, Ok(expected));
        assert_eq!(actual.3, Ok(expected));
        assert_eq!(actual.4, Ok(expected));
        assert_eq!(actual.5, Ok(expected));
    }
    for ((expected, name, code), actual) in expected_reasons.into_iter().zip(reason_results) {
        assert_eq!(actual.0, name);
        assert_eq!(actual.1, code);
        assert_eq!(actual.2, Ok(expected));
        assert_eq!(actual.3, Ok(expected));
        assert_eq!(actual.4, Ok(expected));
        assert_eq!(actual.5, Ok(expected));
    }
}

// Covers: XA-04, S30@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
// Contract: Boundary admission refuses unrecognized spellings, reserved 0_u8 wire codes, and out-of-range wire codes with exact typed AppleNotarizationErrorAdmissionError values.
// Arrange: unknown spelling strings and invalid wire codes (0_u8 and out-of-range codes) for every closed identifier enum.
// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
// Assert: every call returns the exact expected UnrecognizedIdentifierName or InvalidWireCode error tagged with its owning domain.
#[test]
fn closed_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_name = "not_a_valid_identifier";

    // Act
    let domain_name_err = AppleNotarizationErrorDomain::try_from_name(bad_name);
    let domain_zero_err = AppleNotarizationErrorDomain::try_from_wire_code(0_u8);
    let domain_oob_err = AppleNotarizationErrorDomain::try_from(4_u8);
    let cat_name_err = AppleNotarizationFailureCategory::try_from(bad_name);
    let cat_zero_err = AppleNotarizationFailureCategory::try_from_wire_code(0_u8);
    let cat_oob_err = AppleNotarizationFailureCategory::try_from_wire_code(7_u8);
    let reason_name_err = SecurityFrameworkFailureReason::try_from_name(bad_name);
    let reason_zero_err = SecurityFrameworkFailureReason::try_from(0_u8);
    let reason_oob_err = SecurityFrameworkFailureReason::try_from_wire_code(5_u8);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(
            AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName {
                domain: AppleNotarizationErrorDomain::Domain,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        domain_zero_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        cat_name_err,
        Err(
            AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName {
                domain: AppleNotarizationErrorDomain::FailureCategory,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        cat_zero_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::FailureCategory,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        cat_oob_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::FailureCategory,
            wire_code: 7_u8,
        })
    );
    assert_eq!(
        reason_name_err,
        Err(
            AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName {
                domain: AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        reason_zero_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        reason_oob_err,
        Err(AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
            wire_code: 5_u8,
        })
    );
}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-CATEGORY-VALUE-REFUSAL, BRANCH-CATEGORY-PRE-EFFECT-FAILURE
// Contract: AppleNotarizationFailureCategory maps the five refusal categories to ValueRefusal + FetchAuthenticCompatibleArtifact and HostSecurityFramework to PreEffectFailure + VerifyConfigurationAndRetry.
// Arrange: all five value-refusal categories and HostSecurityFramework.
// Act: query pre_effect_disposition(), disposition(), and recovery_action() across every variant.
// Assert: exact pre-effect disposition, widened disposition, and fail-closed recovery action match for every category.
#[test]
fn failure_category_maps_dispositions_and_recovery_actions() {
    // Arrange
    let value_refusal_categories = [
        AppleNotarizationFailureCategory::ArtifactIntegrity,
        AppleNotarizationFailureCategory::PlatformCompatibility,
        AppleNotarizationFailureCategory::SignerLifecycle,
        AppleNotarizationFailureCategory::NotarizationTrust,
        AppleNotarizationFailureCategory::BoundaryContract,
    ];
    let host_category = AppleNotarizationFailureCategory::HostSecurityFramework;

    // Act
    let refusal_mappings: Vec<_> = value_refusal_categories
        .iter()
        .map(|c| {
            (
                c.pre_effect_disposition(),
                c.disposition(),
                c.recovery_action(),
            )
        })
        .collect();
    let host_mapping = (
        host_category.pre_effect_disposition(),
        host_category.disposition(),
        host_category.recovery_action(),
    );

    // Assert
    for mapping in refusal_mappings {
        assert_eq!(
            mapping,
            (
                PreEffectArtifactVerifierDisposition::ValueRefusal,
                ArtifactVerifierDisposition::ValueRefusal,
                ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            )
        );
    }
    assert_eq!(
        host_mapping,
        (
            PreEffectArtifactVerifierDisposition::PreEffectFailure,
            ArtifactVerifierDisposition::PreEffectFailure,
            ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
        )
    );
}
