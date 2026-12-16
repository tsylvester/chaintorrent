//! Unit tests for closed-set ordering, identifier boundary admissions, disposition and refusal-kind predicates, and refusal-detail/cause projections in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_fencing_token, build_settled_output_slot, build_settlement_outcome_envelope,
};

use crate::declaration::{FilesystemIdentifier, FilesystemInputSlot};

use super::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemErrorCause,
    FilesystemErrorConstructionReason, FilesystemErrorDomain, FilesystemRefusalDetail,
    FilesystemRefusalKind, MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
    build_synthetic_filesystem_member_error,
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

/// Covers: SI-05, PR-04, BRANCH-CLOSED-SET-ORDER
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

/// Covers: SI-05, PR-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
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
    for (variant, expected_name, expected_code) in domain_cases {
        assert_eq!(variant.name(), expected_name, "domain name mismatch");
        assert_eq!(variant.wire_code(), expected_code, "domain code mismatch");
        assert_eq!(
            FilesystemErrorDomain::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(FilesystemErrorDomain::try_from(expected_name), Ok(variant));
        assert_eq!(
            FilesystemErrorDomain::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(FilesystemErrorDomain::try_from(expected_code), Ok(variant));
    }
    for (variant, expected_name, expected_code) in disposition_cases {
        assert_eq!(variant.name(), expected_name, "disposition name mismatch");
        assert_eq!(
            variant.wire_code(),
            expected_code,
            "disposition code mismatch"
        );
        assert_eq!(
            FilesystemDisposition::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(FilesystemDisposition::try_from(expected_name), Ok(variant));
        assert_eq!(
            FilesystemDisposition::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(FilesystemDisposition::try_from(expected_code), Ok(variant));
    }
    for (variant, expected_name, expected_code) in cause_cases {
        assert_eq!(variant.name(), expected_name, "cause name mismatch");
        assert_eq!(variant.wire_code(), expected_code, "cause code mismatch");
        assert_eq!(
            FilesystemCauseKind::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(FilesystemCauseKind::try_from(expected_name), Ok(variant));
        assert_eq!(
            FilesystemCauseKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(FilesystemCauseKind::try_from(expected_code), Ok(variant));
    }
    for (variant, expected_name, expected_code) in refusal_cases {
        assert_eq!(variant.name(), expected_name, "refusal name mismatch");
        assert_eq!(variant.wire_code(), expected_code, "refusal code mismatch");
        assert_eq!(
            FilesystemRefusalKind::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(FilesystemRefusalKind::try_from(expected_name), Ok(variant));
        assert_eq!(
            FilesystemRefusalKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(FilesystemRefusalKind::try_from(expected_code), Ok(variant));
    }
} // closed_error_identifiers_round_trip_canonical_names_and_wire_codes

/// Covers: SI-05, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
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
    assert_eq!(
        domain_res,
        Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::Domain,
            unrecognized_name: bad_domain.to_owned(),
        })
    );
    assert_eq!(
        disp_res,
        Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::Disposition,
            unrecognized_name: bad_disp.to_owned(),
        })
    );
    assert_eq!(
        cause_res,
        Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::CauseKind,
            unrecognized_name: bad_cause.to_owned(),
        })
    );
    assert_eq!(
        refusal_res,
        Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::RefusalKind,
            unrecognized_name: bad_refusal.to_owned(),
        })
    );
} // closed_error_identifiers_refuse_unrecognized_names_fail_closed

/// Covers: SI-05, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> reject 0_u8 and out-of-range wire codes fail-closed with UnknownWireCode carrying the typed FilesystemErrorDomain.
/// Arrange: zero and upper-bound+1 wire codes across all four closed error identifier domains.
/// Act: invoke try_from_wire_code and TryFrom<u8> on 0_u8 and out-of-range codes.
/// Assert: every call returns Err(FilesystemErrorConstructionReason::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_error_identifiers_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let zero = 0_u8;
    let domain_high = 5_u8;
    let disp_high = 5_u8;
    let cause_high = 3_u8;
    let refusal_high = 7_u8;

    // Act
    let domain_zero = FilesystemErrorDomain::try_from_wire_code(zero);
    let domain_oob = FilesystemErrorDomain::try_from(domain_high);
    let disp_zero = FilesystemDisposition::try_from_wire_code(zero);
    let disp_oob = FilesystemDisposition::try_from(disp_high);
    let cause_zero = FilesystemCauseKind::try_from_wire_code(zero);
    let cause_oob = FilesystemCauseKind::try_from(cause_high);
    let refusal_zero = FilesystemRefusalKind::try_from_wire_code(zero);
    let refusal_oob = FilesystemRefusalKind::try_from(refusal_high);

    // Assert
    assert_eq!(
        domain_zero,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::Domain,
            wire_code: zero,
        })
    );
    assert_eq!(
        domain_oob,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::Domain,
            wire_code: domain_high,
        })
    );
    assert_eq!(
        disp_zero,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::Disposition,
            wire_code: zero,
        })
    );
    assert_eq!(
        disp_oob,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::Disposition,
            wire_code: disp_high,
        })
    );
    assert_eq!(
        cause_zero,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::CauseKind,
            wire_code: zero,
        })
    );
    assert_eq!(
        cause_oob,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::CauseKind,
            wire_code: cause_high,
        })
    );
    assert_eq!(
        refusal_zero,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::RefusalKind,
            wire_code: zero,
        })
    );
    assert_eq!(
        refusal_oob,
        Err(FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::RefusalKind,
            wire_code: refusal_high,
        })
    );
} // closed_error_identifiers_refuse_zero_and_out_of_range_wire_codes

/// Covers: SI-05, PR-04, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-ALLOWED, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-DISALLOWED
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

/// Covers: SI-05, PR-04, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-RECEIPT-FORM, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-PRE-EFFECT-ONLY, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-SETTLED-REPLAY-OR-CLAIM, BRANCH-REFUSAL-KIND-RECOVERED-INPUTS-ELIGIBILITY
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

/// Covers: SI-05, PR-04, BRANCH-REFUSAL-DETAIL-AND-CAUSE-KIND-PROJECTION, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// Contract: FilesystemRefusalDetail::kind and FilesystemErrorCause::kind project closed discriminant kinds and FilesystemRefusalDetail::fmt formats secret-free identifier and envelope metadata without payload bytes.
/// Arrange: all six FilesystemRefusalDetail variants (including a ReplayedFailure outcome slot holding marker bytes "RAW_OUTCOME_PAYLOAD_BYTES") plus MemberSource and RefusalDetail FilesystemErrorCause values.
/// Act: project kind() across all refusal details and error causes and format every refusal detail via std::fmt::Display.
/// Assert: every kind() matches its closed discriminant and Display texts include canonical spellings and outcome metadata while omitting raw slot payload bytes.
#[test]
fn filesystem_refusal_detail_and_error_cause_project_kinds_and_format_secret_free() {
    // Arrange
    let slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(b"RAW_OUTCOME_PAYLOAD_BYTES".to_vec()),
        ..Default::default()
    });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(token),
            settled_at_unix_millis: Some(1_700_000_123_456),
            payload: Some(SettlementOutcomePayload::OutputProducts { slots: vec![slot] }),
            ..Default::default()
        });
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
            "output_products",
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
            !text.contains("RAW_OUTCOME_PAYLOAD_BYTES"),
            "Display output leaked raw payload bytes: {text:?}"
        );
    }
} // filesystem_refusal_detail_and_error_cause_project_kinds_and_format_secret_free
