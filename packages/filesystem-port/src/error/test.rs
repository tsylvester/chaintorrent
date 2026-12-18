//! Unit tests for closed-set ordering, identifier boundary admissions, disposition and refusal-kind predicates, and refusal-detail/cause projections in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_service_settlement, build_observed_settlement_outcome,
};

use crate::declaration::{FilesystemIdentifier, FilesystemInputSlot};

use super::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemErrorCause,
    FilesystemErrorConstructionReason, FilesystemErrorDomain, FilesystemPreCustodyRefusalDetail,
    FilesystemRefusalDetail, FilesystemRefusalKind, FilesystemSettledRefusalDetail,
    MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS, build_synthetic_filesystem_member_error,
};

fn assert_identifier_all_strictly_ordered<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(
        wire_fn(all[0]),
        1_u8,
        "{label}: wire codes must start at 1_u8"
    );
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must be strictly ascending under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    for &member in all {
        assert!(
            seen_names.insert(name_fn(member)),
            "{label}: duplicate canonical spelling {}",
            name_fn(member)
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let iterated: Vec<T> = collected.into_iter().collect();
    assert_eq!(iterated, all, "{label}: BTreeSet order must equal ALL");
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed error identifier enum's ALL slice is strictly ascending under derived Ord and wire_code starting at 1_u8 and matches BTreeSet iteration order.
/// Arrange: ALL slices across FilesystemErrorDomain, FilesystemDisposition, FilesystemCauseKind, and FilesystemRefusalKind.
/// Act: verify adjacent Ord and wire_code inequalities, unique canonical spellings, and reverse-inserted BTreeSet iteration order.
/// Assert: all four ALL slices are strictly ascending in Ord and wire_code with unique snake-case names and MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS equals 16.
#[test]
fn closed_error_identifier_enums_order_strictly_with_all_and_wire_codes() {
    // Arrange
    let domain_all = &FilesystemErrorDomain::ALL;
    let disposition_all = &FilesystemDisposition::ALL;
    let cause_kind_all = &FilesystemCauseKind::ALL;
    let refusal_kind_all = &FilesystemRefusalKind::ALL;

    // Act
    let reversed_dispositions: BTreeSet<_> = disposition_all.iter().copied().rev().collect();
    let ordered_dispositions: Vec<_> = reversed_dispositions.into_iter().collect();

    // Assert
    assert_eq!(MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS, 16_usize);
    assert_eq!(ordered_dispositions, disposition_all);
    assert_identifier_all_strictly_ordered(
        "FilesystemErrorDomain",
        domain_all,
        FilesystemErrorDomain::name,
        FilesystemErrorDomain::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemDisposition",
        disposition_all,
        FilesystemDisposition::name,
        FilesystemDisposition::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemCauseKind",
        cause_kind_all,
        FilesystemCauseKind::name,
        FilesystemCauseKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemRefusalKind",
        refusal_kind_all,
        FilesystemRefusalKind::name,
        FilesystemRefusalKind::wire_code,
    );
} // closed_error_identifier_enums_order_strictly_with_all_and_wire_codes

fn assert_identifier_round_trip_cases<T>(
    label: &str,
    cases: &[(T, &'static str, u8)],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    try_name_fn: fn(&str) -> Result<T, FilesystemErrorConstructionReason>,
    try_wire_fn: fn(u8) -> Result<T, FilesystemErrorConstructionReason>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = FilesystemErrorConstructionReason>
        + TryFrom<u8, Error = FilesystemErrorConstructionReason>,
{
    for &(variant, expected_name, expected_code) in cases {
        assert_eq!(name_fn(variant), expected_name, "{label} name mismatch");
        assert_eq!(wire_fn(variant), expected_code, "{label} code mismatch");
        assert_eq!(try_name_fn(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(try_wire_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed variant of FilesystemErrorDomain, FilesystemDisposition, FilesystemCauseKind, and FilesystemRefusalKind maps to its canonical snake-case name and nonzero wire code and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: explicit variant-to-(spelling, wire_code) tables across all four closed error identifier enums.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> for every row.
/// Assert: every row matches its declared spelling and wire_code and round-trips to Ok(variant).
#[test]
fn closed_error_identifiers_round_trip_canonical_names_and_wire_codes() {
    // Arrange
    let domain_cases = [
        (FilesystemErrorDomain::Domain, "domain", 1_u8),
        (FilesystemErrorDomain::Disposition, "disposition", 2_u8),
        (FilesystemErrorDomain::CauseKind, "cause_kind", 3_u8),
        (FilesystemErrorDomain::RefusalKind, "refusal_kind", 4_u8),
    ];
    let disposition_cases = [
        (FilesystemDisposition::ValueRefusal, "value_refusal", 1_u8),
        (
            FilesystemDisposition::PreEffectFailure,
            "pre_effect_failure",
            2_u8,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8,
        ),
    ];
    let cause_cases = [
        (FilesystemCauseKind::MemberSource, "member_source", 1_u8),
        (FilesystemCauseKind::RefusalDetail, "refusal_detail", 2_u8),
    ];
    let refusal_cases = [
        (
            FilesystemRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
            1_u8,
        ),
        (
            FilesystemRefusalKind::UnselectedIdentifier,
            "unselected_identifier",
            2_u8,
        ),
        (
            FilesystemRefusalKind::ReplayedFailure,
            "replayed_failure",
            3_u8,
        ),
        (
            FilesystemRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
            4_u8,
        ),
        (
            FilesystemRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
            5_u8,
        ),
        (
            FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
            6_u8,
        ),
    ];

    // Act
    let first_domain_try = FilesystemErrorDomain::try_from("domain");
    let first_disp_try = FilesystemDisposition::try_from(1_u8);

    // Assert
    assert_eq!(first_domain_try, Ok(FilesystemErrorDomain::Domain));
    assert_eq!(first_disp_try, Ok(FilesystemDisposition::ValueRefusal));
    assert_identifier_round_trip_cases(
        "domain",
        &domain_cases,
        FilesystemErrorDomain::name,
        FilesystemErrorDomain::wire_code,
        FilesystemErrorDomain::try_from_name,
        FilesystemErrorDomain::try_from_wire_code,
    );
    assert_identifier_round_trip_cases(
        "disposition",
        &disposition_cases,
        FilesystemDisposition::name,
        FilesystemDisposition::wire_code,
        FilesystemDisposition::try_from_name,
        FilesystemDisposition::try_from_wire_code,
    );
    assert_identifier_round_trip_cases(
        "cause",
        &cause_cases,
        FilesystemCauseKind::name,
        FilesystemCauseKind::wire_code,
        FilesystemCauseKind::try_from_name,
        FilesystemCauseKind::try_from_wire_code,
    );
    assert_identifier_round_trip_cases(
        "refusal",
        &refusal_cases,
        FilesystemRefusalKind::name,
        FilesystemRefusalKind::wire_code,
        FilesystemRefusalKind::try_from_name,
        FilesystemRefusalKind::try_from_wire_code,
    );
} // closed_error_identifiers_round_trip_canonical_names_and_wire_codes

fn assert_unknown_name_refused<T: Eq + std::fmt::Debug>(
    actual: Result<T, FilesystemErrorConstructionReason>,
    domain: FilesystemErrorDomain,
    unrecognized_name: &str,
) {
    assert_eq!(
        actual,
        Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain,
            unrecognized_name: unrecognized_name.to_owned(),
        })
    );
}

/// Covers: SI-05@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> reject unrecognized text fail-closed with UnknownIdentifierName carrying the typed FilesystemErrorDomain.
/// Arrange: unrecognized boundary strings across all four closed error identifier domains.
/// Act: invoke try_from_name and TryFrom<&str> on each unrecognized string.
/// Assert: every call returns Err(FilesystemErrorConstructionReason::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_error_identifiers_refuse_unrecognized_names_fail_closed() {
    // Arrange
    let bad_domain = "unknown_domain";
    let bad_disp = "VALUE_REFUSAL";
    let bad_cause = "vendor_error";
    let bad_refusal = "";

    // Act
    let domain_res = FilesystemErrorDomain::try_from_name(bad_domain);
    let disp_res = FilesystemDisposition::try_from(bad_disp);
    let cause_res = FilesystemCauseKind::try_from_name(bad_cause);
    let refusal_res = FilesystemRefusalKind::try_from(bad_refusal);

    // Assert
    assert_unknown_name_refused(domain_res, FilesystemErrorDomain::Domain, bad_domain);
    assert_unknown_name_refused(disp_res, FilesystemErrorDomain::Disposition, bad_disp);
    assert_unknown_name_refused(cause_res, FilesystemErrorDomain::CauseKind, bad_cause);
    assert_unknown_name_refused(refusal_res, FilesystemErrorDomain::RefusalKind, bad_refusal);
} // closed_error_identifiers_refuse_unrecognized_names_fail_closed

fn assert_identifier_refuses_zero_and_oob<T>(
    domain: FilesystemErrorDomain,
    oob_code: u8,
    try_wire_fn: fn(u8) -> Result<T, FilesystemErrorConstructionReason>,
) where
    T: Eq + std::fmt::Debug + TryFrom<u8, Error = FilesystemErrorConstructionReason>,
{
    assert_eq!(
        try_wire_fn(0_u8),
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(oob_code),
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain,
            wire_code: oob_code,
        })
    );
}

/// Covers: SI-05@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> reject 0_u8 and out-of-range wire codes fail-closed with UnknownWireCode carrying the typed FilesystemErrorDomain.
/// Arrange: zero and upper-bound+1 wire codes across all four closed error identifier domains.
/// Act: invoke try_from_wire_code and TryFrom<u8> on 0_u8 and out-of-range codes.
/// Assert: every call returns Err(FilesystemErrorConstructionReason::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_error_identifiers_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let zero = 0_u8;

    // Act
    let domain_zero = FilesystemErrorDomain::try_from_wire_code(zero);

    // Assert
    assert_eq!(
        domain_zero,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::Domain,
            wire_code: zero,
        })
    );
    assert_identifier_refuses_zero_and_oob(
        FilesystemErrorDomain::Domain,
        5_u8,
        FilesystemErrorDomain::try_from_wire_code,
    );
    assert_identifier_refuses_zero_and_oob(
        FilesystemErrorDomain::Disposition,
        5_u8,
        FilesystemDisposition::try_from_wire_code,
    );
    assert_identifier_refuses_zero_and_oob(
        FilesystemErrorDomain::CauseKind,
        3_u8,
        FilesystemCauseKind::try_from_wire_code,
    );
    assert_identifier_refuses_zero_and_oob(
        FilesystemErrorDomain::RefusalKind,
        7_u8,
        FilesystemRefusalKind::try_from_wire_code,
    );
} // closed_error_identifiers_refuse_zero_and_out_of_range_wire_codes

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-ALLOWED, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-DISALLOWED
/// Contract: FilesystemDisposition::admits_pre_custody_recovery returns true solely for ValueRefusal and PreEffectFailure and false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: explicit table of all four closed FilesystemDisposition variants paired with expected boolean recovery outcomes.
/// Act: evaluate admits_pre_custody_recovery on every variant.
/// Assert: ValueRefusal and PreEffectFailure return true; SettledPostEffectFailure and AmbiguousInFlightFailure return false.
#[test]
fn filesystem_disposition_classifies_pre_custody_recovery_eligibility() {
    // Arrange
    let cases = [
        (
            "value_refusal_allows_recovery",
            FilesystemDisposition::ValueRefusal,
            true,
        ),
        (
            "pre_effect_allows_recovery",
            FilesystemDisposition::PreEffectFailure,
            true,
        ),
        (
            "settled_post_effect_disallows_recovery",
            FilesystemDisposition::SettledPostEffectFailure,
            false,
        ),
        (
            "ambiguous_in_flight_disallows_recovery",
            FilesystemDisposition::AmbiguousInFlightFailure,
            false,
        ),
    ];

    // Act
    let evaluated: Vec<(&str, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, disposition, expected)| {
            (
                case_name,
                disposition.admits_pre_custody_recovery(),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in evaluated {
        assert_eq!(actual, expected, "{case_name}");
    }
} // filesystem_disposition_classifies_pre_custody_recovery_eligibility

/// Covers: SI-05@v2, PR-04@v2, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-RECEIPT-FORM, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-PRE-EFFECT-ONLY, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-SETTLED-REPLAY-OR-CLAIM, BRANCH-REFUSAL-KIND-RECOVERED-INPUTS-ELIGIBILITY
/// Contract: FilesystemRefusalKind::admits_disposition and admits_recovered_inputs enforce the complete 6x4 refusal-to-disposition and single-use recovery matrix.
/// Arrange: table of all six FilesystemRefusalKind variants with expected 4-disposition compatibility flags and recovered-input eligibility flags.
/// Act: evaluate admits_disposition across FilesystemDisposition::ALL and admits_recovered_inputs on every FilesystemRefusalKind.
/// Assert: every cell in the 6x4 disposition matrix and all six recovered-input eligibility flags match the declared contract.
#[test]
fn filesystem_refusal_kind_enforces_disposition_matrix_and_recovery_eligibility() {
    // Arrange
    let matrix = [
        (
            FilesystemRefusalKind::ReceiptFormRefusal,
            [true, false, false, false],
            true,
        ),
        (
            FilesystemRefusalKind::UnselectedIdentifier,
            [true, true, false, false],
            true,
        ),
        (
            FilesystemRefusalKind::ReplayedFailure,
            [true, true, true, false],
            false,
        ),
        (
            FilesystemRefusalKind::LiveLeaseConflict,
            [true, true, false, false],
            true,
        ),
        (
            FilesystemRefusalKind::KeyPayloadMismatch,
            [true, true, false, false],
            true,
        ),
        (
            FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
            [true, true, true, false],
            false,
        ),
    ];

    // Act
    let actual_rows: Vec<(FilesystemRefusalKind, [bool; 4], bool)> = matrix
        .iter()
        .map(|&(kind, _, _)| {
            let disp_flags = [
                kind.admits_disposition(FilesystemDisposition::ValueRefusal),
                kind.admits_disposition(FilesystemDisposition::PreEffectFailure),
                kind.admits_disposition(FilesystemDisposition::SettledPostEffectFailure),
                kind.admits_disposition(FilesystemDisposition::AmbiguousInFlightFailure),
            ];
            (kind, disp_flags, kind.admits_recovered_inputs())
        })
        .collect();

    // Assert
    for ((kind, expected_disp, expected_rec), (_, actual_disp, actual_rec)) in
        matrix.into_iter().zip(actual_rows)
    {
        assert_eq!(
            actual_disp,
            expected_disp,
            "disposition matrix mismatch for {}",
            kind.name()
        );
        assert_eq!(
            actual_rec,
            expected_rec,
            "recovered-input eligibility mismatch for {}",
            kind.name()
        );
    }
} // filesystem_refusal_kind_enforces_disposition_matrix_and_recovery_eligibility

/// Covers: SI-05@v2, PR-04@v2, BRANCH-REFUSAL-DETAIL-AND-CAUSE-KIND-PROJECTION, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE@v2
/// Contract: FilesystemRefusalDetail::kind and FilesystemErrorCause::kind project closed discriminant kinds and Display across FilesystemRefusalDetail, FilesystemPreCustodyRefusalDetail, and FilesystemSettledRefusalDetail formats secret-free identifier and ObservedSettlementOutcome metadata without payload bytes.
/// Arrange: all six FilesystemRefusalDetail variants (with ObservedSettlementOutcome carrying marker bytes "RAW_OBSERVED_FACT_BYTES"), all three FilesystemPreCustodyRefusalDetail variants, both FilesystemSettledRefusalDetail variants, plus MemberSource and RefusalDetail FilesystemErrorCause values.
/// Act: project kind() across all refusal details and error causes and format every refusal detail and narrowed refusal detail via std::fmt::Display.
/// Assert: every kind() matches its closed discriminant and Display texts include canonical spellings and ObservedSettlementFactKind::name metadata while omitting raw observed_fact_bytes.
#[test]
fn filesystem_refusal_detail_and_error_cause_project_kinds_and_format_secret_free() {
    // Arrange
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            observed_at_unix_millis: Some(1_700_000_120_000),
            observed_fact_bytes: Some(b"RAW_OBSERVED_FACT_BYTES".to_vec()),
        });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(token),
            settled_at_unix_millis: Some(1_700_000_123_456),
            observation: Some(observation),
            ..Default::default()
        });
    let pre_custody_details = [
        FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
            identifier: FilesystemIdentifier::Os,
        },
        FilesystemPreCustodyRefusalDetail::LiveLeaseConflict,
        FilesystemPreCustodyRefusalDetail::KeyPayloadMismatch,
    ];
    let settled_details = [
        FilesystemSettledRefusalDetail::ReplayedFailure {
            outcome: outcome.clone(),
        },
        FilesystemSettledRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let details = [
        (
            FilesystemRefusalDetail::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::MerkleCommitmentRoot,
            },
            FilesystemRefusalKind::ReceiptFormRefusal,
            "merkle_commitment_root",
        ),
        (
            FilesystemRefusalDetail::UnselectedIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
            FilesystemRefusalKind::UnselectedIdentifier,
            "os",
        ),
        (
            FilesystemRefusalDetail::ReplayedFailure { outcome },
            FilesystemRefusalKind::ReplayedFailure,
            "deadline_elapsed_unfulfilled",
        ),
        (
            FilesystemRefusalDetail::LiveLeaseConflict,
            FilesystemRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            FilesystemRefusalDetail::KeyPayloadMismatch,
            FilesystemRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
            FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let member_cause = FilesystemErrorCause::MemberSource(Box::new(
        build_synthetic_filesystem_member_error(Default::default()),
    ));
    let refusal_cause =
        FilesystemErrorCause::RefusalDetail(FilesystemRefusalDetail::LiveLeaseConflict);

    // Act
    let member_cause_kind = member_cause.kind();
    let refusal_cause_kind = refusal_cause.kind();
    let pre_custody_rendered: Vec<(String, String)> = pre_custody_details
        .into_iter()
        .map(|detail| (detail.to_string(), detail.into_refusal_detail().to_string()))
        .collect();
    let settled_rendered: Vec<(String, String)> = settled_details
        .into_iter()
        .map(|detail| (detail.to_string(), detail.into_refusal_detail().to_string()))
        .collect();
    let rendered: Vec<(FilesystemRefusalKind, FilesystemRefusalKind, String, &str)> = details
        .into_iter()
        .map(|(detail, expected_kind, expected_substr)| {
            let actual_kind = detail.kind();
            let text = detail.to_string();
            (actual_kind, expected_kind, text, expected_substr)
        })
        .collect();

    // Assert
    assert_eq!(member_cause_kind, FilesystemCauseKind::MemberSource);
    assert_eq!(refusal_cause_kind, FilesystemCauseKind::RefusalDetail);
    for (narrowed_text, widened_text) in pre_custody_rendered {
        assert_eq!(narrowed_text, widened_text);
    }
    for (narrowed_text, widened_text) in settled_rendered {
        assert_eq!(narrowed_text, widened_text);
        assert!(!narrowed_text.contains("RAW_OBSERVED_FACT_BYTES"));
    }
    for (actual_kind, expected_kind, text, expected_substr) in rendered {
        assert_eq!(actual_kind, expected_kind);
        assert!(
            text.contains(expected_kind.name()),
            "Display output {text:?} missing refusal kind name {}",
            expected_kind.name()
        );
        assert!(
            text.contains(expected_substr),
            "Display output {text:?} missing expected token {expected_substr:?}"
        );
        assert!(
            !text.contains("RAW_OBSERVED_FACT_BYTES"),
            "Display output leaked raw observed_fact_bytes: {text:?}"
        );
    }
} // filesystem_refusal_detail_and_error_cause_project_kinds_and_format_secret_free
