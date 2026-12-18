//! Unit tests for closed `signature-port/error` identifier spellings, nonzero `u8` wire codes, and boundary admissions.

use super::{
    SignatureCauseKind, SignatureDisposition, SignatureErrorDomain, SignatureErrorValidationReason,
    SignatureRefusalKind, SignatureSafeRecoveryAction,
};

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING
/// Contract: every closed variant across SignatureErrorDomain, SignatureDisposition, SignatureRefusalKind, SignatureCauseKind, and SignatureSafeRecoveryAction maps via name(self) to its distinct canonical lowercase snake-case spelling.
/// Arrange: ALL slices of all five closed error-identifier enums.
/// Act: project (variant, variant.name()) across each enum's ALL slice.
/// Assert: every enum's ALL slice matches its complete variant list and exact canonical snake-case spellings with zero duplicates.
#[test]
fn error_identifiers_map_every_variant_to_distinct_canonical_snake_case_spellings() {
    // Arrange
    let domain_all = SignatureErrorDomain::ALL;
    let disposition_all = SignatureDisposition::ALL;
    let refusal_all = SignatureRefusalKind::ALL;
    let cause_all = SignatureCauseKind::ALL;
    let recovery_all = SignatureSafeRecoveryAction::ALL;

    // Act
    let domain_spellings = domain_all.map(|v| (v, v.name()));
    let disposition_spellings = disposition_all.map(|v| (v, v.name()));
    let refusal_spellings = refusal_all.map(|v| (v, v.name()));
    let cause_spellings = cause_all.map(|v| (v, v.name()));
    let recovery_spellings = recovery_all.map(|v| (v, v.name()));

    // Assert
    assert_eq!(
        domain_spellings,
        [
            (SignatureErrorDomain::Domain, "domain"),
            (
                SignatureErrorDomain::FailureDisposition,
                "failure_disposition"
            ),
            (SignatureErrorDomain::RefusalKind, "refusal_kind"),
            (SignatureErrorDomain::CauseKind, "cause_kind"),
            (
                SignatureErrorDomain::SafeRecoveryAction,
                "safe_recovery_action"
            ),
        ]
    );
    assert_eq!(
        disposition_spellings,
        [
            (SignatureDisposition::ValueRefusal, "value_refusal"),
            (SignatureDisposition::PreEffectFailure, "pre_effect_failure"),
            (
                SignatureDisposition::SettledPostEffectFailure,
                "settled_post_effect_failure"
            ),
            (
                SignatureDisposition::AmbiguousInFlightFailure,
                "ambiguous_in_flight_failure"
            ),
        ]
    );
    assert_eq!(
        refusal_spellings,
        [
            (
                SignatureRefusalKind::ReceiptFormRefusal,
                "receipt_form_refusal"
            ),
            (
                SignatureRefusalKind::UnselectedIdentifier,
                "unselected_identifier"
            ),
            (SignatureRefusalKind::ReplayedFailure, "replayed_failure"),
            (
                SignatureRefusalKind::LiveLeaseConflict,
                "live_lease_conflict"
            ),
            (
                SignatureRefusalKind::KeyPayloadMismatch,
                "key_payload_mismatch"
            ),
            (
                SignatureRefusalKind::AlreadyClaimedSingleUseOutput,
                "already_claimed_single_use_output"
            ),
        ]
    );
    assert_eq!(
        cause_spellings,
        [
            (SignatureCauseKind::MemberSource, "member_source"),
            (SignatureCauseKind::RefusalDetail, "refusal_detail"),
        ]
    );
    assert_eq!(
        recovery_spellings,
        [
            (
                SignatureSafeRecoveryAction::RejectInputAndInspectCause,
                "reject_input_and_inspect_cause"
            ),
            (
                SignatureSafeRecoveryAction::RetryBeforeEffectWithRecoveredInput,
                "retry_before_effect_with_recovered_input"
            ),
            (
                SignatureSafeRecoveryAction::CorrectWiringOrPlanSelection,
                "correct_wiring_or_plan_selection"
            ),
            (
                SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease,
                "await_or_reconcile_in_flight_lease"
            ),
            (
                SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay,
                "inspect_settled_outcome_without_replay"
            ),
        ]
    );
} // error_identifiers_map_every_variant_to_distinct_canonical_snake_case_spellings

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> admit every declared snake-case spelling across all five closed error-identifier enums into its exact owning variant.
/// Arrange: independent spelling-to-variant tables for all five closed error-identifier enums.
/// Act: evaluate try_from_name and TryFrom::try_from on each known spelling.
/// Assert: both boundary entrypoints return Ok(expected_variant) for every row.
#[test]
fn error_identifiers_admit_every_declared_name_via_try_from_name_and_try_from_str() {
    // Arrange
    let domain_cases = [
        ("domain", SignatureErrorDomain::Domain),
        (
            "failure_disposition",
            SignatureErrorDomain::FailureDisposition,
        ),
        ("refusal_kind", SignatureErrorDomain::RefusalKind),
        ("cause_kind", SignatureErrorDomain::CauseKind),
        (
            "safe_recovery_action",
            SignatureErrorDomain::SafeRecoveryAction,
        ),
    ];
    let disposition_cases = [
        ("value_refusal", SignatureDisposition::ValueRefusal),
        ("pre_effect_failure", SignatureDisposition::PreEffectFailure),
        (
            "settled_post_effect_failure",
            SignatureDisposition::SettledPostEffectFailure,
        ),
        (
            "ambiguous_in_flight_failure",
            SignatureDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let refusal_cases = [
        (
            "receipt_form_refusal",
            SignatureRefusalKind::ReceiptFormRefusal,
        ),
        (
            "unselected_identifier",
            SignatureRefusalKind::UnselectedIdentifier,
        ),
        ("replayed_failure", SignatureRefusalKind::ReplayedFailure),
        (
            "live_lease_conflict",
            SignatureRefusalKind::LiveLeaseConflict,
        ),
        (
            "key_payload_mismatch",
            SignatureRefusalKind::KeyPayloadMismatch,
        ),
        (
            "already_claimed_single_use_output",
            SignatureRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];
    let cause_cases = [
        ("member_source", SignatureCauseKind::MemberSource),
        ("refusal_detail", SignatureCauseKind::RefusalDetail),
    ];
    let recovery_cases = [
        (
            "reject_input_and_inspect_cause",
            SignatureSafeRecoveryAction::RejectInputAndInspectCause,
        ),
        (
            "retry_before_effect_with_recovered_input",
            SignatureSafeRecoveryAction::RetryBeforeEffectWithRecoveredInput,
        ),
        (
            "correct_wiring_or_plan_selection",
            SignatureSafeRecoveryAction::CorrectWiringOrPlanSelection,
        ),
        (
            "await_or_reconcile_in_flight_lease",
            SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease,
        ),
        (
            "inspect_settled_outcome_without_replay",
            SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay,
        ),
    ];

    // Act
    let domain_outcomes = domain_cases.map(|(spelling, expected)| {
        (
            spelling,
            SignatureErrorDomain::try_from_name(spelling),
            SignatureErrorDomain::try_from(spelling),
            expected,
        )
    });
    let disposition_outcomes = disposition_cases.map(|(spelling, expected)| {
        (
            spelling,
            SignatureDisposition::try_from_name(spelling),
            SignatureDisposition::try_from(spelling),
            expected,
        )
    });
    let refusal_outcomes = refusal_cases.map(|(spelling, expected)| {
        (
            spelling,
            SignatureRefusalKind::try_from_name(spelling),
            SignatureRefusalKind::try_from(spelling),
            expected,
        )
    });
    let cause_outcomes = cause_cases.map(|(spelling, expected)| {
        (
            spelling,
            SignatureCauseKind::try_from_name(spelling),
            SignatureCauseKind::try_from(spelling),
            expected,
        )
    });
    let recovery_outcomes = recovery_cases.map(|(spelling, expected)| {
        (
            spelling,
            SignatureSafeRecoveryAction::try_from_name(spelling),
            SignatureSafeRecoveryAction::try_from(spelling),
            expected,
        )
    });

    // Assert
    for (spelling, by_name, by_try, expected) in domain_outcomes {
        assert_eq!(by_name, Ok(expected), "domain {spelling}");
        assert_eq!(by_try, Ok(expected), "domain TryFrom {spelling}");
    }
    for (spelling, by_name, by_try, expected) in disposition_outcomes {
        assert_eq!(by_name, Ok(expected), "disposition {spelling}");
        assert_eq!(by_try, Ok(expected), "disposition TryFrom {spelling}");
    }
    for (spelling, by_name, by_try, expected) in refusal_outcomes {
        assert_eq!(by_name, Ok(expected), "refusal {spelling}");
        assert_eq!(by_try, Ok(expected), "refusal TryFrom {spelling}");
    }
    for (spelling, by_name, by_try, expected) in cause_outcomes {
        assert_eq!(by_name, Ok(expected), "cause {spelling}");
        assert_eq!(by_try, Ok(expected), "cause TryFrom {spelling}");
    }
    for (spelling, by_name, by_try, expected) in recovery_outcomes {
        assert_eq!(by_name, Ok(expected), "recovery {spelling}");
        assert_eq!(by_try, Ok(expected), "recovery TryFrom {spelling}");
    }
} // error_identifiers_admit_every_declared_name_via_try_from_name_and_try_from_str

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName naming the target SignatureErrorDomain and exact unrecognized text when boundary text matches no member in ALL.
/// Arrange: unknown, empty, uppercase, and whitespace-padded strings across all five closed error-identifier domains.
/// Act: evaluate try_from_name and TryFrom::try_from on each unrecognized spelling.
/// Assert: every call returns Err(SignatureErrorValidationReason::UnknownIdentifierName) with exact domain and unrecognized_name.
#[test]
fn error_identifiers_refuse_unrecognized_names_under_each_owning_domain() {
    // Arrange
    let bad_domain = "";
    let bad_disposition = "VALUE_REFUSAL";
    let bad_refusal = "receipt_form_refusal ";
    let bad_cause = "vendor_cause";
    let bad_recovery = "bypass_signature_verification";

    // Act
    let domain_err = SignatureErrorDomain::try_from_name(bad_domain);
    let domain_try_err = SignatureErrorDomain::try_from(bad_domain);
    let disposition_err = SignatureDisposition::try_from_name(bad_disposition);
    let refusal_err = SignatureRefusalKind::try_from(bad_refusal);
    let cause_err = SignatureCauseKind::try_from_name(bad_cause);
    let recovery_err = SignatureSafeRecoveryAction::try_from(bad_recovery);

    // Assert
    let expected_domain_err = Err(SignatureErrorValidationReason::UnknownIdentifierName {
        domain: SignatureErrorDomain::Domain,
        unrecognized_name: String::new(),
    });
    assert_eq!(domain_err, expected_domain_err);
    assert_eq!(domain_try_err, expected_domain_err);
    assert_eq!(
        disposition_err,
        Err(SignatureErrorValidationReason::UnknownIdentifierName {
            domain: SignatureErrorDomain::FailureDisposition,
            unrecognized_name: "VALUE_REFUSAL".to_owned(),
        })
    );
    assert_eq!(
        refusal_err,
        Err(SignatureErrorValidationReason::UnknownIdentifierName {
            domain: SignatureErrorDomain::RefusalKind,
            unrecognized_name: "receipt_form_refusal ".to_owned(),
        })
    );
    assert_eq!(
        cause_err,
        Err(SignatureErrorValidationReason::UnknownIdentifierName {
            domain: SignatureErrorDomain::CauseKind,
            unrecognized_name: "vendor_cause".to_owned(),
        })
    );
    assert_eq!(
        recovery_err,
        Err(SignatureErrorValidationReason::UnknownIdentifierName {
            domain: SignatureErrorDomain::SafeRecoveryAction,
            unrecognized_name: "bypass_signature_verification".to_owned(),
        })
    );
} // error_identifiers_refuse_unrecognized_names_under_each_owning_domain

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-U8-WIRE-CODE
/// Contract: every closed variant across all five error-identifier enums maps via wire_code(self) to its distinct nonzero u8 code 1..=N with 0_u8 reserved.
/// Arrange: ALL slices of SignatureErrorDomain, SignatureDisposition, SignatureRefusalKind, SignatureCauseKind, and SignatureSafeRecoveryAction.
/// Act: project wire_code() over each enum's ALL slice.
/// Assert: wire codes equal [1..=5], [1..=4], [1..=6], [1, 2], and [1..=5] respectively with zero 0_u8 assignments.
#[test]
fn error_identifiers_map_every_variant_to_distinct_nonzero_u8_wire_codes() {
    // Arrange
    let domain_all = SignatureErrorDomain::ALL;
    let disposition_all = SignatureDisposition::ALL;
    let refusal_all = SignatureRefusalKind::ALL;
    let cause_all = SignatureCauseKind::ALL;
    let recovery_all = SignatureSafeRecoveryAction::ALL;

    // Act
    let domain_codes = domain_all.map(SignatureErrorDomain::wire_code);
    let disposition_codes = disposition_all.map(SignatureDisposition::wire_code);
    let refusal_codes = refusal_all.map(SignatureRefusalKind::wire_code);
    let cause_codes = cause_all.map(SignatureCauseKind::wire_code);
    let recovery_codes = recovery_all.map(SignatureSafeRecoveryAction::wire_code);

    // Assert
    assert_eq!(domain_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
    assert_eq!(disposition_codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(refusal_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
    assert_eq!(cause_codes, [1_u8, 2_u8]);
    assert_eq!(recovery_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
} // error_identifiers_map_every_variant_to_distinct_nonzero_u8_wire_codes

/// Covers: CR-03@v2, BRANCH-ERROR-U8-WIRE-CODE-ADMIT-KNOWN
/// Contract: try_from_wire_code and TryFrom<u8> admit every declared nonzero u8 wire code across all five error-identifier enums into its exact owning variant.
/// Arrange: independent (wire_code, expected_variant) tables for all five error-identifier enums.
/// Act: evaluate try_from_wire_code and TryFrom::try_from on each declared u8 wire code.
/// Assert: both boundary entrypoints return Ok(expected_variant) for every row.
#[test]
fn error_identifiers_admit_every_declared_u8_wire_code_via_try_from_wire_code_and_try_from_u8() {
    // Arrange
    let domain_cases = [
        (1_u8, SignatureErrorDomain::Domain),
        (2_u8, SignatureErrorDomain::FailureDisposition),
        (3_u8, SignatureErrorDomain::RefusalKind),
        (4_u8, SignatureErrorDomain::CauseKind),
        (5_u8, SignatureErrorDomain::SafeRecoveryAction),
    ];
    let disposition_cases = [
        (1_u8, SignatureDisposition::ValueRefusal),
        (2_u8, SignatureDisposition::PreEffectFailure),
        (3_u8, SignatureDisposition::SettledPostEffectFailure),
        (4_u8, SignatureDisposition::AmbiguousInFlightFailure),
    ];
    let refusal_cases = [
        (1_u8, SignatureRefusalKind::ReceiptFormRefusal),
        (2_u8, SignatureRefusalKind::UnselectedIdentifier),
        (3_u8, SignatureRefusalKind::ReplayedFailure),
        (4_u8, SignatureRefusalKind::LiveLeaseConflict),
        (5_u8, SignatureRefusalKind::KeyPayloadMismatch),
        (6_u8, SignatureRefusalKind::AlreadyClaimedSingleUseOutput),
    ];
    let cause_cases = [
        (1_u8, SignatureCauseKind::MemberSource),
        (2_u8, SignatureCauseKind::RefusalDetail),
    ];
    let recovery_cases = [
        (
            1_u8,
            SignatureSafeRecoveryAction::RejectInputAndInspectCause,
        ),
        (
            2_u8,
            SignatureSafeRecoveryAction::RetryBeforeEffectWithRecoveredInput,
        ),
        (
            3_u8,
            SignatureSafeRecoveryAction::CorrectWiringOrPlanSelection,
        ),
        (
            4_u8,
            SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease,
        ),
        (
            5_u8,
            SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay,
        ),
    ];

    // Act
    let domain_outcomes = domain_cases.map(|(code, expected)| {
        (
            SignatureErrorDomain::try_from_wire_code(code),
            SignatureErrorDomain::try_from(code),
            expected,
        )
    });
    let disposition_outcomes = disposition_cases.map(|(code, expected)| {
        (
            SignatureDisposition::try_from_wire_code(code),
            SignatureDisposition::try_from(code),
            expected,
        )
    });
    let refusal_outcomes = refusal_cases.map(|(code, expected)| {
        (
            SignatureRefusalKind::try_from_wire_code(code),
            SignatureRefusalKind::try_from(code),
            expected,
        )
    });
    let cause_outcomes = cause_cases.map(|(code, expected)| {
        (
            SignatureCauseKind::try_from_wire_code(code),
            SignatureCauseKind::try_from(code),
            expected,
        )
    });
    let recovery_outcomes = recovery_cases.map(|(code, expected)| {
        (
            SignatureSafeRecoveryAction::try_from_wire_code(code),
            SignatureSafeRecoveryAction::try_from(code),
            expected,
        )
    });

    // Assert
    for (by_code, by_try, expected) in domain_outcomes {
        assert_eq!(by_code, Ok(expected));
        assert_eq!(by_try, Ok(expected));
    }
    for (by_code, by_try, expected) in disposition_outcomes {
        assert_eq!(by_code, Ok(expected));
        assert_eq!(by_try, Ok(expected));
    }
    for (by_code, by_try, expected) in refusal_outcomes {
        assert_eq!(by_code, Ok(expected));
        assert_eq!(by_try, Ok(expected));
    }
    for (by_code, by_try, expected) in cause_outcomes {
        assert_eq!(by_code, Ok(expected));
        assert_eq!(by_try, Ok(expected));
    }
    for (by_code, by_try, expected) in recovery_outcomes {
        assert_eq!(by_code, Ok(expected));
        assert_eq!(by_try, Ok(expected));
    }
} // error_identifiers_admit_every_declared_u8_wire_code_via_try_from_wire_code_and_try_from_u8

/// Covers: CR-03@v2, BRANCH-ERROR-U8-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: try_from_wire_code and TryFrom<u8> fail closed with UnknownU8WireCode naming the target SignatureErrorDomain and rejected u8 code on reserved 0_u8 and out-of-range codes.
/// Arrange: reserved 0_u8 and upper out-of-range u8 codes for all five error-identifier domains.
/// Act: evaluate try_from_wire_code and TryFrom::try_from on each invalid code.
/// Assert: every call returns Err(SignatureErrorValidationReason::UnknownU8WireCode) with exact domain and wire_code.
#[test]
fn error_identifiers_refuse_zero_and_out_of_range_u8_wire_codes() {
    // Arrange
    let zero_code = 0_u8;
    let domain_overflow = 6_u8;
    let disposition_overflow = 5_u8;
    let refusal_overflow = 7_u8;
    let cause_overflow = 3_u8;
    let recovery_overflow = u8::MAX;

    // Act
    let domain_zero = SignatureErrorDomain::try_from_wire_code(zero_code);
    let domain_hi = SignatureErrorDomain::try_from(domain_overflow);
    let disposition_zero = SignatureDisposition::try_from_wire_code(zero_code);
    let disposition_hi = SignatureDisposition::try_from(disposition_overflow);
    let refusal_zero = SignatureRefusalKind::try_from_wire_code(zero_code);
    let refusal_hi = SignatureRefusalKind::try_from(refusal_overflow);
    let cause_zero = SignatureCauseKind::try_from_wire_code(zero_code);
    let cause_hi = SignatureCauseKind::try_from(cause_overflow);
    let recovery_zero = SignatureSafeRecoveryAction::try_from_wire_code(zero_code);
    let recovery_hi = SignatureSafeRecoveryAction::try_from(recovery_overflow);

    // Assert
    assert_eq!(
        domain_zero,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_hi,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::Domain,
            wire_code: 6_u8,
        })
    );
    assert_eq!(
        disposition_zero,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::FailureDisposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        disposition_hi,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::FailureDisposition,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        refusal_zero,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::RefusalKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        refusal_hi,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::RefusalKind,
            wire_code: 7_u8,
        })
    );
    assert_eq!(
        cause_zero,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::CauseKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        cause_hi,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::CauseKind,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        recovery_zero,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::SafeRecoveryAction,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        recovery_hi,
        Err(SignatureErrorValidationReason::UnknownU8WireCode {
            domain: SignatureErrorDomain::SafeRecoveryAction,
            wire_code: u8::MAX,
        })
    );
} // error_identifiers_refuse_zero_and_out_of_range_u8_wire_codes
