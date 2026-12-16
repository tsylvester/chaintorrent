//! Unit tests proving closed-set spellings and canonical ordering, disposition single-use eligibility, and refusal-detail lifecycle admission matrices for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{CipherIdentifier, CipherInputSlot};

use super::{
    CipherAlignmentRefusalReason, CipherCauseKind, CipherCounterOverflowReason, CipherDisposition,
    CipherReceiptRefusalReason, CipherRefusalDetail, CipherRefusalKind,
};

/// Covers: CR-01@v2, CR-07@v2, BRANCH-DISPOSITION-SPELLING-AND-DISPLAY, BRANCH-REFUSAL-AND-CAUSE-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: CipherDisposition, CipherRefusalKind, and CipherCauseKind map every variant to its distinct snake-case spelling without numeric codes, render self.name() in Display, and order strictly ascending in ALL order.
/// Arrange: independent expected spelling arrays and reversed BTreeSet collections for CipherDisposition, CipherRefusalKind, and CipherCauseKind.
/// Act: collect name() and to_string() across each ALL slice, check pairwise strict Ord ordering, and collect reversed BTreeSet entries.
/// Assert: name() and Display match expected canonical snake-case arrays with zero ASCII digits, unique spelling sets equal ALL lengths, adjacent ALL pairs satisfy a < b, and BTreeSet reproduces ALL.
#[test]
fn closed_sets_expose_distinct_canonical_spellings_display_and_strict_ascending_order() {
    // Arrange
    let expected_dispositions = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let expected_refusal_kinds = [
        "receipt_form_refusal",
        "counter_overflow",
        "alignment_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];
    let expected_cause_kinds = ["member_source", "family_refusal"];

    // Act
    let disposition_names = CipherDisposition::ALL.map(CipherDisposition::name);
    let disposition_displays = CipherDisposition::ALL.map(|item| item.to_string());
    let refusal_names = CipherRefusalKind::ALL.map(CipherRefusalKind::name);
    let refusal_displays = CipherRefusalKind::ALL.map(|item| item.to_string());
    let cause_names = CipherCauseKind::ALL.map(CipherCauseKind::name);
    let cause_displays = CipherCauseKind::ALL.map(|item| item.to_string());

    let ordered_dispositions: Vec<CipherDisposition> = CipherDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_refusal_kinds: Vec<CipherRefusalKind> = CipherRefusalKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_cause_kinds: Vec<CipherCauseKind> = CipherCauseKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(disposition_names, expected_dispositions);
    assert_eq!(
        disposition_displays
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        expected_dispositions
    );
    assert_eq!(
        disposition_names.into_iter().collect::<BTreeSet<_>>().len(),
        CipherDisposition::ALL.len()
    );
    assert!(
        disposition_names
            .iter()
            .all(|spelling| !spelling.chars().any(|ch| ch.is_ascii_digit()))
    );
    assert!(
        CipherDisposition::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(ordered_dispositions.as_slice(), &CipherDisposition::ALL);

    assert_eq!(refusal_names, expected_refusal_kinds);
    assert_eq!(
        refusal_displays
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        expected_refusal_kinds
    );
    assert_eq!(
        refusal_names.into_iter().collect::<BTreeSet<_>>().len(),
        CipherRefusalKind::ALL.len()
    );
    assert!(
        refusal_names
            .iter()
            .all(|spelling| !spelling.chars().any(|ch| ch.is_ascii_digit()))
    );
    assert!(
        CipherRefusalKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(ordered_refusal_kinds.as_slice(), &CipherRefusalKind::ALL);

    assert_eq!(cause_names, expected_cause_kinds);
    assert_eq!(
        cause_displays
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        expected_cause_kinds
    );
    assert_eq!(
        cause_names.into_iter().collect::<BTreeSet<_>>().len(),
        CipherCauseKind::ALL.len()
    );
    assert!(
        cause_names
            .iter()
            .all(|spelling| !spelling.chars().any(|ch| ch.is_ascii_digit()))
    );
    assert!(
        CipherCauseKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(ordered_cause_kinds.as_slice(), &CipherCauseKind::ALL);
} // closed_sets_expose_distinct_canonical_spellings_display_and_strict_ascending_order

/// Covers: CR-07@v2, BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-REFUSES-POST-CUSTODY-SINGLE-USE-RECOVERY
/// Contract: CipherDisposition::admits_single_use_recovery returns true for ValueRefusal and PreEffectFailure and false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table pairing each closed CipherDisposition variant with its expected pre-effect single-use recovery eligibility boolean.
/// Act: evaluate CipherDisposition::admits_single_use_recovery for each case.
/// Assert: every disposition returns its exact expected boolean.
#[test]
fn cipher_disposition_admits_single_use_recovery_only_on_pre_effect_dispositions() {
    // Arrange
    let cases = [
        ("value_refusal", CipherDisposition::ValueRefusal, true),
        (
            "pre_effect_failure",
            CipherDisposition::PreEffectFailure,
            true,
        ),
        (
            "settled_post_effect_failure",
            CipherDisposition::SettledPostEffectFailure,
            false,
        ),
        (
            "ambiguous_in_flight_failure",
            CipherDisposition::AmbiguousInFlightFailure,
            false,
        ),
    ];

    // Act
    let actual: Vec<(&str, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, disposition, expected)| {
            (
                case_name,
                disposition.admits_single_use_recovery(),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, result, expected) in actual {
        assert_eq!(result, expected, "case {case_name}");
    }
} // cipher_disposition_admits_single_use_recovery_only_on_pre_effect_dispositions

/// Covers: CR-01@v2, CR-07@v2, BRANCH-REFUSAL-DETAIL-KIND-AND-DEFAULT-DISPOSITION, BRANCH-REFUSAL-DETAIL-DISPOSITION-ADMITTED, BRANCH-REFUSAL-DETAIL-DISPOSITION-REFUSED, BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-ELIGIBILITY
/// Contract: CipherRefusalDetail maps all eight variants to their CipherRefusalKind, default CipherDisposition, 4-disposition lifecycle admission flags, and 4-disposition single-use recovery eligibility flags (forcing false on ReplayedFailure).
/// Arrange: eight CipherRefusalDetail fixtures covering every closed arm paired with independent expected kind, default_disposition, 4-element admits_disposition mask, and 4-element admits_single_use_recovery mask.
/// Act: evaluate kind(), default_disposition(), admits_disposition(), and admits_single_use_recovery() across CipherDisposition::ALL for every row.
/// Assert: each row's kind, default_disposition, 4-disposition admission mask, and 4-disposition single-use recovery mask equal the expected tuples.
#[test]
fn cipher_refusal_detail_projects_kind_default_disposition_and_lifecycle_admission_matrix() {
    // Arrange
    let cases = [
        (
            "receipt_form_refusal",
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGeometry,
                reason: CipherReceiptRefusalReason::GeometryFormUnaccepted {
                    received_form: PieceGeometryForm::FieldFrame {
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                        extent_width: ExtentWireWidth::SixtyFour,
                    },
                },
            },
            CipherRefusalKind::ReceiptFormRefusal,
            CipherDisposition::ValueRefusal,
            [true, true, false, false],
            [true, true, false, false],
        ),
        (
            "counter_overflow",
            CipherRefusalDetail::CounterOverflow {
                reason: CipherCounterOverflowReason::CheckedArithmeticOverflow,
            },
            CipherRefusalKind::CounterOverflow,
            CipherDisposition::ValueRefusal,
            [true, true, false, false],
            [true, true, false, false],
        ),
        (
            "alignment_refusal",
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::EmptySlicePayload,
            },
            CipherRefusalKind::AlignmentRefusal,
            CipherDisposition::ValueRefusal,
            [true, true, false, false],
            [true, true, false, false],
        ),
        (
            "unselected_identifier",
            CipherRefusalDetail::UnselectedIdentifier {
                identifier: CipherIdentifier::Aes256Ctr,
            },
            CipherRefusalKind::UnselectedIdentifier,
            CipherDisposition::ValueRefusal,
            [true, true, false, false],
            [true, true, false, false],
        ),
        (
            "replayed_failure",
            CipherRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                ),
            },
            CipherRefusalKind::ReplayedFailure,
            CipherDisposition::ValueRefusal,
            [true, true, true, false],
            [false, false, false, false],
        ),
        (
            "live_lease_conflict",
            CipherRefusalDetail::LiveLeaseConflict,
            CipherRefusalKind::LiveLeaseConflict,
            CipherDisposition::PreEffectFailure,
            [false, true, false, true],
            [true, true, false, false],
        ),
        (
            "key_payload_mismatch",
            CipherRefusalDetail::KeyPayloadMismatch,
            CipherRefusalKind::KeyPayloadMismatch,
            CipherDisposition::ValueRefusal,
            [true, true, false, false],
            [true, true, false, false],
        ),
        (
            "already_claimed_single_use_output",
            CipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            CipherRefusalKind::AlreadyClaimedSingleUseOutput,
            CipherDisposition::SettledPostEffectFailure,
            [true, false, true, false],
            [true, true, false, false],
        ),
    ];

    // Act
    let evaluated: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                detail,
                expected_kind,
                expected_default,
                expected_admitted,
                expected_recovery,
            )| {
                let actual_kind = detail.kind();
                let actual_default = detail.default_disposition();
                let actual_admitted =
                    CipherDisposition::ALL.map(|disp| detail.admits_disposition(disp));
                let actual_recovery =
                    CipherDisposition::ALL.map(|disp| detail.admits_single_use_recovery(disp));
                (
                    case_name,
                    actual_kind,
                    expected_kind,
                    actual_default,
                    expected_default,
                    actual_admitted,
                    expected_admitted,
                    actual_recovery,
                    expected_recovery,
                )
            },
        )
        .collect();

    // Assert
    for (
        case_name,
        actual_kind,
        expected_kind,
        actual_default,
        expected_default,
        actual_admitted,
        expected_admitted,
        actual_recovery,
        expected_recovery,
    ) in evaluated
    {
        assert_eq!(actual_kind, expected_kind, "kind for {case_name}");
        assert_eq!(
            actual_default, expected_default,
            "default_disposition for {case_name}"
        );
        assert_eq!(
            actual_admitted, expected_admitted,
            "admits_disposition mask for {case_name}"
        );
        assert_eq!(
            actual_recovery, expected_recovery,
            "admits_single_use_recovery mask for {case_name}"
        );
    }
} // cipher_refusal_detail_projects_kind_default_disposition_and_lifecycle_admission_matrix
