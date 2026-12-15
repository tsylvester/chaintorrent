//! Unit tests proving [`EntropyDisposition`], [`EntropySlot`], [`EntropyCauseKind`], [`EntropyRefusalDetail`], and [`EntropyErrorCause`] contracts of [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_fencing_token, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope,
};

use crate::declaration::{
    EntropyDeclarationError, EntropyIdentifier, RANDOM_BYTES_SLOT_NAME, REQUEST_SLOT_NAME,
};

use super::interface::{
    EntropyCauseKind, EntropyDisposition, EntropyErrorCause, EntropyRefusalDetail, EntropySlot,
};

/// Covers: CR-05, BRANCH-DISPOSITION-SPELLING, BRANCH-DISPOSITION-DISPLAY
/// Contract: EntropyDisposition::name and Display map all four closed failure dispositions to distinct canonical snake-case spellings.
/// Arrange: table of all four closed EntropyDisposition variants paired with independent expected snake-case literals.
/// Act: evaluate name() and Display formatting across every disposition row.
/// Assert: every row matches its canonical spelling in both name() and Display, and all four spellings are pairwise distinct.
#[test]
fn disposition_name_and_display_map_all_variants_to_distinct_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-SPELLING:value_refusal",
            EntropyDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            "BRANCH-DISPOSITION-SPELLING:pre_effect_failure",
            EntropyDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
        (
            "BRANCH-DISPOSITION-SPELLING:settled_post_effect_failure",
            EntropyDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            "BRANCH-DISPOSITION-SPELLING:ambiguous_in_flight_failure",
            EntropyDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let mut distinct = BTreeSet::new();

    for (case_name, disposition, expected_spelling) in cases {
        // Act
        let spelling = disposition.name();
        let display_text = format!("{disposition}");

        // Assert
        assert_eq!(spelling, expected_spelling, "{case_name}");
        assert_eq!(
            display_text, expected_spelling,
            "BRANCH-DISPOSITION-DISPLAY:{case_name}"
        );
        distinct.insert(spelling);
    }
    assert_eq!(distinct.len(), 4);
} // disposition_name_and_display_map_all_variants_to_distinct_canonical_spellings

/// Covers: CR-05, BRANCH-DISPOSITION-PRE-EFFECT-TRUE, BRANCH-DISPOSITION-PRE-EFFECT-FALSE
/// Contract: EntropyDisposition::is_pre_effect returns true for ValueRefusal and PreEffectFailure and false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table of all four closed EntropyDisposition variants paired with expected boolean pre-effect classifications.
/// Act: evaluate is_pre_effect() on each disposition row.
/// Assert: pre-effect variants return true and settled/in-flight variants return false.
#[test]
fn disposition_is_pre_effect_classifies_pre_effect_and_post_or_in_flight_dispositions() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-PRE-EFFECT-TRUE:value_refusal",
            EntropyDisposition::ValueRefusal,
            true,
        ),
        (
            "BRANCH-DISPOSITION-PRE-EFFECT-TRUE:pre_effect_failure",
            EntropyDisposition::PreEffectFailure,
            true,
        ),
        (
            "BRANCH-DISPOSITION-PRE-EFFECT-FALSE:settled_post_effect_failure",
            EntropyDisposition::SettledPostEffectFailure,
            false,
        ),
        (
            "BRANCH-DISPOSITION-PRE-EFFECT-FALSE:ambiguous_in_flight_failure",
            EntropyDisposition::AmbiguousInFlightFailure,
            false,
        ),
    ];

    for (case_name, disposition, expected) in cases {
        // Act
        let actual = disposition.is_pre_effect();

        // Assert
        assert_eq!(actual, expected, "{case_name}");
    }
} // disposition_is_pre_effect_classifies_pre_effect_and_post_or_in_flight_dispositions

/// Covers: CR-05, BRANCH-SLOT-SPELLING, BRANCH-SLOT-DISPLAY
/// Contract: EntropySlot::name and Display map Request to "request" and RandomBytes to "random_bytes" matching crate::declaration slot constants.
/// Arrange: table of both closed EntropySlot variants with independent expected boundary slot spellings and declaration constants.
/// Act: evaluate name() and Display formatting on each slot row.
/// Assert: each row matches its canonical boundary spelling, aligns with REQUEST_SLOT_NAME / RANDOM_BYTES_SLOT_NAME, and both spellings are distinct.
#[test]
fn slot_name_and_display_map_to_canonical_declaration_slot_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-SLOT-SPELLING:request",
            EntropySlot::Request,
            "request",
            REQUEST_SLOT_NAME,
        ),
        (
            "BRANCH-SLOT-SPELLING:random_bytes",
            EntropySlot::RandomBytes,
            "random_bytes",
            RANDOM_BYTES_SLOT_NAME,
        ),
    ];
    let mut distinct = BTreeSet::new();

    for (case_name, slot, expected_literal, declaration_constant) in cases {
        // Act
        let spelling = slot.name();
        let display_text = format!("{slot}");

        // Assert
        assert_eq!(spelling, expected_literal, "{case_name}");
        assert_eq!(spelling, declaration_constant, "{case_name}");
        assert_eq!(
            display_text, expected_literal,
            "BRANCH-SLOT-DISPLAY:{case_name}"
        );
        distinct.insert(spelling);
    }
    assert_eq!(distinct.len(), 2);
} // slot_name_and_display_map_to_canonical_declaration_slot_spellings

/// Covers: CR-05, BRANCH-CAUSE-KIND-SPELLING, BRANCH-CAUSE-KIND-DISPLAY
/// Contract: EntropyCauseKind::name and Display map MemberSource to "member_source" and RefusalDetail to "refusal_detail".
/// Arrange: table of both closed EntropyCauseKind variants paired with independent snake-case literals.
/// Act: evaluate name() and Display formatting across both cause-kind rows.
/// Assert: each row matches its canonical snake-case spelling in name() and Display, and both spellings are distinct.
#[test]
fn cause_kind_name_and_display_map_both_arms_to_distinct_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-CAUSE-KIND-SPELLING:member_source",
            EntropyCauseKind::MemberSource,
            "member_source",
        ),
        (
            "BRANCH-CAUSE-KIND-SPELLING:refusal_detail",
            EntropyCauseKind::RefusalDetail,
            "refusal_detail",
        ),
    ];
    let mut distinct = BTreeSet::new();

    for (case_name, kind, expected_spelling) in cases {
        // Act
        let spelling = kind.name();
        let display_text = format!("{kind}");

        // Assert
        assert_eq!(spelling, expected_spelling, "{case_name}");
        assert_eq!(
            display_text, expected_spelling,
            "BRANCH-CAUSE-KIND-DISPLAY:{case_name}"
        );
        distinct.insert(spelling);
    }
    assert_eq!(distinct.len(), 2);
} // cause_kind_name_and_display_map_both_arms_to_distinct_canonical_spellings

/// Covers: CR-05, BRANCH-REFUSAL-DETAIL-KIND-SPELLING
/// Contract: EntropyRefusalDetail::kind_name maps all six closed refusal-detail variants to distinct canonical snake-case spellings.
/// Arrange: table of all six closed EntropyRefusalDetail variants constructed via builders where payloads are owned structs.
/// Act: evaluate kind_name() across every refusal-detail row.
/// Assert: every row matches its canonical snake-case kind spelling and all six spellings are pairwise distinct.
#[test]
fn refusal_detail_kind_name_maps_all_six_variants_to_distinct_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:receipt_form_refusal",
            EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            },
            "receipt_form_refusal",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:unselected_identifier",
            EntropyRefusalDetail::UnselectedIdentifier {
                identifier: EntropyIdentifier::Os,
            },
            "unselected_identifier",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:replayed_failure",
            EntropyRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(Default::default()),
            },
            "replayed_failure",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:live_lease_conflict",
            EntropyRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:key_payload_mismatch",
            EntropyRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-KIND-SPELLING:already_claimed_single_use_output",
            EntropyRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let mut distinct = BTreeSet::new();

    for (case_name, detail, expected_kind) in cases {
        // Act
        let kind = detail.kind_name();

        // Assert
        assert_eq!(kind, expected_kind, "{case_name}");
        distinct.insert(kind);
    }
    assert_eq!(distinct.len(), 6);
} // refusal_detail_kind_name_maps_all_six_variants_to_distinct_canonical_spellings

/// Covers: CR-05, BRANCH-REFUSAL-DETAIL-DISPLAY
/// Contract: EntropyRefusalDetail::fmt renders secret-free diagnostics across all six variants from typed slot, identifier, and outcome-envelope metadata without emitting raw payload bytes.
/// Arrange: table covering ReceiptFormRefusal (Request and RandomBytes), UnselectedIdentifier (Os), ReplayedFailure (both OutputProducts and ObservedSettlement carrying canary bytes), LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Act: format each EntropyRefusalDetail row through std::fmt::Display.
/// Assert: every row matches its exact secret-free diagnostic literal and contains zero raw outcome payload canary bytes.
#[test]
fn refusal_detail_display_formats_secret_free_diagnostics_without_raw_payload_bytes() {
    // Arrange
    let cases = [
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:receipt_form_request",
            EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            },
            "entropy receipt form refusal on slot request",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:receipt_form_random_bytes",
            EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::RandomBytes,
            },
            "entropy receipt form refusal on slot random_bytes",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:unselected_identifier_os",
            EntropyRefusalDetail::UnselectedIdentifier {
                identifier: EntropyIdentifier::Os,
            },
            "unselected entropy member identifier os",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:replayed_failure_output_products",
            EntropyRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides {
                        fencing_token: Some(build_fencing_token(
                            FencingTokenConstructorParamsOverrides { sequence: Some(7) },
                        )),
                        settled_at_unix_millis: Some(1_700_000_009_000),
                        payload: Some(SettlementOutcomePayload::OutputProducts {
                            slots: vec![build_settled_output_slot(
                                SettledOutputSlotConstructorParamsOverrides {
                                    encoded_bytes: Some(b"RAW_OUTCOME_SLOT_SECRET_CANARY".to_vec()),
                                    ..Default::default()
                                },
                            )],
                        }),
                        ..Default::default()
                    },
                ),
            },
            "replayed entropy settlement failure (kind=output_products, token=FencingToken(7), settled_at_unix_millis=1700000009000)",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:replayed_failure_observed_settlement",
            EntropyRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides {
                        fencing_token: Some(build_fencing_token(
                            FencingTokenConstructorParamsOverrides { sequence: Some(11) },
                        )),
                        settled_at_unix_millis: Some(1_700_000_012_000),
                        payload: Some(SettlementOutcomePayload::ObservedSettlement(
                            build_observed_service_settlement(
                                ObservedServiceSettlementConstructorParamsOverrides {
                                    fact_kind: Some(
                                        ObservedSettlementFactKind::RevertedOnServiceState,
                                    ),
                                    observed_at_unix_millis: Some(1_700_000_011_000),
                                    observed_fact_bytes: Some(b"RAW_OBSERVED_FACT_CANARY".to_vec()),
                                },
                            ),
                        )),
                        ..Default::default()
                    },
                ),
            },
            "replayed entropy settlement failure (kind=observed_service_settlement, token=FencingToken(11), settled_at_unix_millis=1700000012000)",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:live_lease_conflict",
            EntropyRefusalDetail::LiveLeaseConflict,
            "live lease conflict for entropy execution",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:key_payload_mismatch",
            EntropyRefusalDetail::KeyPayloadMismatch,
            "idempotency key payload fingerprint mismatch for entropy execution",
        ),
        (
            "BRANCH-REFUSAL-DETAIL-DISPLAY:already_claimed_single_use_output",
            EntropyRefusalDetail::AlreadyClaimedSingleUseOutput,
            "single-use entropy output slot already claimed",
        ),
    ];

    for (case_name, detail, expected_message) in cases {
        // Act
        let rendered = format!("{detail}");

        // Assert
        assert_eq!(rendered, expected_message, "{case_name}");
        assert!(
            !rendered.contains("RAW_OUTCOME_SLOT"),
            "{case_name}: leaked output-slot payload bytes"
        );
        assert!(
            !rendered.contains("RAW_OBSERVED_FACT"),
            "{case_name}: leaked observed-fact payload bytes"
        );
    }
} // refusal_detail_display_formats_secret_free_diagnostics_without_raw_payload_bytes

/// Covers: CR-05, BRANCH-CAUSE-WRAP-MEMBER-SOURCE, BRANCH-CAUSE-WRAP-REFUSAL-DETAIL, BRANCH-CAUSE-CLASSIFY-MEMBER-SOURCE, BRANCH-CAUSE-CLASSIFY-REFUSAL-DETAIL
/// Contract: EntropyErrorCause::member_source boxes concrete errors into uniquely owned MemberSource custody, EntropyErrorCause::refusal_detail wraps RefusalDetail directly, and cause_kind classifies each arm without downcasting.
/// Arrange: EntropyDeclarationError::ZeroDrawByteLength and EntropyRefusalDetail::ReceiptFormRefusal on RandomBytes.
/// Act: wrap each cause through its EntropyErrorCause constructor and evaluate cause_kind().
/// Assert: member_source classifies as EntropyCauseKind::MemberSource and downcasts back to ZeroDrawByteLength; refusal_detail classifies as EntropyCauseKind::RefusalDetail and holds the exact ReceiptFormRefusal payload.
#[test]
fn error_cause_constructors_wrap_and_classify_member_source_and_refusal_detail() {
    // Arrange
    let source_error = EntropyDeclarationError::ZeroDrawByteLength;
    let refusal = EntropyRefusalDetail::ReceiptFormRefusal {
        expected_slot: EntropySlot::RandomBytes,
    };

    // Act
    let member_cause = EntropyErrorCause::member_source(source_error);
    let refusal_cause = EntropyErrorCause::refusal_detail(refusal);
    let member_kind = member_cause.cause_kind();
    let refusal_kind = refusal_cause.cause_kind();

    // Assert
    assert_eq!(member_kind, EntropyCauseKind::MemberSource);
    assert_eq!(refusal_kind, EntropyCauseKind::RefusalDetail);
    let recovered_member = match &member_cause {
        EntropyErrorCause::MemberSource(boxed) => {
            boxed.downcast_ref::<EntropyDeclarationError>().copied()
        }
        EntropyErrorCause::RefusalDetail(_) => None,
    };
    let recovered_refusal = match &refusal_cause {
        EntropyErrorCause::MemberSource(_) => None,
        EntropyErrorCause::RefusalDetail(detail) => Some(detail),
    };
    assert_eq!(
        recovered_member,
        Some(EntropyDeclarationError::ZeroDrawByteLength)
    );
    assert_eq!(
        recovered_refusal,
        Some(&EntropyRefusalDetail::ReceiptFormRefusal {
            expected_slot: EntropySlot::RandomBytes,
        })
    );
} // error_cause_constructors_wrap_and_classify_member_source_and_refusal_detail

/// Covers: CR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: EntropyDisposition, EntropySlot, and EntropyCauseKind derive total Ord matching their ALL slices.
/// Arrange: ALL slices of EntropyDisposition, EntropySlot, and EntropyCauseKind.
/// Act: verify strict ascending Ord windows across each ALL slice and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_ord(&EntropyDisposition::ALL);
    assert_ord(&EntropySlot::ALL);
    assert_ord(&EntropyCauseKind::ALL);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
