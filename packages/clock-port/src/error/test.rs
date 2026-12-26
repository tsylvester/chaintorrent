//! Unit tests proving closed identifier spellings, refusal classifications, opaque member-source downcasting, equality, diagnostics, and `std::error::Error` chains of [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};

use crate::declaration::{
    CLOCK_REQUEST_INPUT_SLOT, CLOCK_TIMESTAMP_OUTPUT_SLOT, ClockDeclarationError, ClockIdentifier,
    ClockOperationKind,
};

use super::interface::{
    ClockDisposition, ClockError, ClockErrorCause, ClockProductSlot, ClockRefusalDetail,
    ClockRefusalKind,
};
use super::mock::{
    ClockErrorConstructorParamsOverrides, SyntheticClockMemberError,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_clock_error_constructor_params,
    build_synthetic_clock_member_error,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-DISPOSITION-SPELLING
/// Contract: ClockDisposition::name maps all four closed variants to distinct canonical snake-case spellings.
/// Arrange: table of all four ClockDisposition variants paired with branch-tagged case names and independent expected spellings.
/// Act: evaluate ClockDisposition::name across all four rows and collect unique spellings into a BTreeSet.
/// Assert: each variant renders its exact canonical spelling and all four spellings are pairwise distinct.
#[test]
fn clock_disposition_name_maps_all_four_variants_to_distinct_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLOCK-DISPOSITION-SPELLING: ValueRefusal",
            ClockDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            "BRANCH-CLOCK-DISPOSITION-SPELLING: PreEffectFailure",
            ClockDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
        (
            "BRANCH-CLOCK-DISPOSITION-SPELLING: SettledPostEffectFailure",
            ClockDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            "BRANCH-CLOCK-DISPOSITION-SPELLING: AmbiguousInFlightFailure",
            ClockDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let mut unique_spellings = BTreeSet::new();

    for (case_name, disposition, expected_spelling) in cases {
        // Act
        let actual_spelling = disposition.name();
        unique_spellings.insert(actual_spelling);

        // Assert
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
    }
    assert_eq!(unique_spellings.len(), 4);
} // clock_disposition_name_maps_all_four_variants_to_distinct_canonical_spellings

/// Covers: XA-06@v3, BRANCH-CLOCK-PRODUCT-SLOT-SPELLING
/// Contract: ClockProductSlot::name maps RequestInput and TimestampOutput to distinct canonical slot spellings anchored to crate::declaration.
/// Arrange: table of both closed ClockProductSlot variants paired with branch-tagged case names, independent literal spellings, and declaration slot constants.
/// Act: evaluate ClockProductSlot::name across both rows and collect unique spellings into a BTreeSet.
/// Assert: each slot renders its exact canonical literal and matches its crate::declaration constant, and both spellings are distinct.
#[test]
fn clock_product_slot_name_maps_both_slots_to_distinct_declaration_constants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLOCK-PRODUCT-SLOT-SPELLING: RequestInput",
            ClockProductSlot::RequestInput,
            "clock_request",
            CLOCK_REQUEST_INPUT_SLOT,
        ),
        (
            "BRANCH-CLOCK-PRODUCT-SLOT-SPELLING: TimestampOutput",
            ClockProductSlot::TimestampOutput,
            "clock_timestamp",
            CLOCK_TIMESTAMP_OUTPUT_SLOT,
        ),
    ];
    let mut unique_spellings = BTreeSet::new();

    for (case_name, slot, expected_literal, declaration_constant) in cases {
        // Act
        let actual_spelling = slot.name();
        unique_spellings.insert(actual_spelling);

        // Assert
        assert_eq!(actual_spelling, expected_literal, "{case_name}");
        assert_eq!(actual_spelling, declaration_constant, "{case_name}");
    }
    assert_eq!(unique_spellings.len(), 2);
} // clock_product_slot_name_maps_both_slots_to_distinct_declaration_constants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-REFUSAL-KIND-SPELLING, BRANCH-CLOCK-REFUSAL-DETAIL-KIND
/// Contract: ClockRefusalDetail::kind classifies every closed refusal detail variant into its corresponding ClockRefusalKind, and ClockRefusalKind::name maps all six kinds to distinct canonical spellings.
/// Arrange: table covering all six ClockRefusalDetail variants paired with branch-tagged case names, expected ClockRefusalKind values, and independent expected spellings.
/// Act: evaluate ClockRefusalDetail::kind and ClockRefusalKind::name across every row and collect unique kinds and spellings into BTreeSets.
/// Assert: each detail maps to its expected ClockRefusalKind and canonical spelling, and all six refusal kinds and spellings are pairwise distinct.
#[test]
fn clock_refusal_kind_and_detail_classify_and_spell_all_six_closed_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: ReceiptFormRefusal RequestInput",
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
            ClockRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: ReceiptFormRefusal TimestampOutput",
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            },
            ClockRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: UnselectedIdentifier",
            ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            },
            ClockRefusalKind::UnselectedIdentifier,
            "unselected_identifier",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: ReplayedFailure",
            ClockRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                ),
            },
            ClockRefusalKind::ReplayedFailure,
            "replayed_failure",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: LiveLeaseConflict",
            ClockRefusalDetail::LiveLeaseConflict,
            ClockRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: KeyPayloadMismatch",
            ClockRefusalDetail::KeyPayloadMismatch,
            ClockRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING: AlreadyClaimedSingleUseOutput",
            ClockRefusalDetail::AlreadyClaimedSingleUseOutput,
            ClockRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let mut unique_kinds = BTreeSet::new();
    let mut unique_spellings = BTreeSet::new();

    for (case_name, detail, expected_kind, expected_spelling) in cases {
        // Act
        let actual_kind = detail.kind();
        let actual_spelling = actual_kind.name();
        unique_kinds.insert(actual_kind);
        unique_spellings.insert(actual_spelling);

        // Assert
        assert_eq!(actual_kind, expected_kind, "{case_name}");
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
    }
    assert_eq!(unique_kinds.len(), 6);
    assert_eq!(unique_spellings.len(), 6);
} // clock_refusal_kind_and_detail_classify_and_spell_all_six_closed_variants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-CAUSE-FROM-MEMBER-ERROR, BRANCH-CLOCK-CAUSE-EQ-BOTH-MEMBER-SOURCES, BRANCH-CLOCK-CAUSE-EQ-BOTH-REFUSAL-DETAILS, BRANCH-CLOCK-CAUSE-EQ-VARIANT-MISMATCH
/// Contract: ClockErrorCause::from_member_error boxes member errors into Send + Sync + 'static MemberSource arms, and ClockErrorCause::eq treats two MemberSource arms as outer-equal, compares RefusalDetail structurally, and rejects cross-variant pairs in both orders.
/// Arrange: table of ClockErrorCause pairs covering distinct concrete member sources, matching and differing refusal details, and both cross-variant orderings.
/// Act: verify ClockErrorCause satisfies Send + Sync + 'static and evaluate PartialEq (left == right) across every row.
/// Assert: each ClockErrorCause comparison equals its expected boolean outcome.
#[test]
fn clock_error_cause_from_member_error_and_eq_enforce_opaque_and_refusal_rules() {
    // Arrange
    assert_send_sync_static::<ClockErrorCause>();
    let cases = [
        (
            "BRANCH-CLOCK-CAUSE-FROM-MEMBER-ERROR, BRANCH-CLOCK-CAUSE-EQ-BOTH-MEMBER-SOURCES: distinct member error types compare outer-equal",
            ClockErrorCause::from_member_error(build_synthetic_clock_member_error(
                SyntheticClockMemberErrorOverrides {
                    operation: Some(ClockOperationKind::MonotonicSample),
                    diagnostic_code: Some(11_u32),
                },
            )),
            ClockErrorCause::from_member_error(ClockDeclarationError::ZeroRetryDelay),
            true,
        ),
        (
            "BRANCH-CLOCK-CAUSE-EQ-BOTH-REFUSAL-DETAILS: matching refusal details compare equal",
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            true,
        ),
        (
            "BRANCH-CLOCK-CAUSE-EQ-BOTH-REFUSAL-DETAILS: differing refusal details compare unequal",
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            }),
            false,
        ),
        (
            "BRANCH-CLOCK-CAUSE-EQ-VARIANT-MISMATCH: MemberSource versus RefusalDetail",
            ClockErrorCause::from_member_error(build_synthetic_clock_member_error(
                SyntheticClockMemberErrorOverrides::default(),
            )),
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::LiveLeaseConflict),
            false,
        ),
        (
            "BRANCH-CLOCK-CAUSE-EQ-VARIANT-MISMATCH: RefusalDetail versus MemberSource",
            ClockErrorCause::RefusalDetail(ClockRefusalDetail::KeyPayloadMismatch),
            ClockErrorCause::from_member_error(build_synthetic_clock_member_error(
                SyntheticClockMemberErrorOverrides::default(),
            )),
            false,
        ),
    ];

    for (case_name, left_cause, right_cause, expected_equal) in cases {
        // Act
        let actual_equal = left_cause == right_cause;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }
} // clock_error_cause_from_member_error_and_eq_enforce_opaque_and_refusal_rules

/// Covers: XA-06@v3, BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE
/// Contract: ClockError::new constructs a Send + Sync + 'static error whose refusal-detail arm exposes disposition() and Some(&ClockRefusalDetail) while returning None from member_source(), downcast_member_source(), and Error::source().
/// Arrange: table of refusal-backed ClockError fixtures spanning all four ClockDisposition variants via ClockError::new and build_clock_error.
/// Act: verify ClockError satisfies Send + Sync + 'static and inspect disposition(), refusal_detail(), member_source(), downcast_member_source(), and Error::source() on each row.
/// Assert: disposition() and refusal_detail() equal their independent expected values, and member_source(), downcast_member_source(), and Error::source() all return None.
#[test]
fn clock_error_new_and_inspectors_expose_disposition_and_refusal_detail_without_member_source() {
    // Arrange
    assert_send_sync_static::<ClockError>();
    let cases = [
        (
            "BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE: default ValueRefusal ReceiptFormRefusal",
            ClockError::new(build_clock_error_constructor_params(
                ClockErrorConstructorParamsOverrides::default(),
            )),
            ClockDisposition::ValueRefusal,
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        ),
        (
            "BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE: PreEffectFailure UnselectedIdentifier",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::UnselectedIdentifier {
                        identifier: ClockIdentifier::OsClock,
                    },
                )),
            }),
            ClockDisposition::PreEffectFailure,
            ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            },
        ),
        (
            "BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE: SettledPostEffectFailure AlreadyClaimedSingleUseOutput",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
            }),
            ClockDisposition::SettledPostEffectFailure,
            ClockRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
        (
            "BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE: AmbiguousInFlightFailure LiveLeaseConflict",
            build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: Some(ClockErrorCause::RefusalDetail(
                    ClockRefusalDetail::LiveLeaseConflict,
                )),
            }),
            ClockDisposition::AmbiguousInFlightFailure,
            ClockRefusalDetail::LiveLeaseConflict,
        ),
    ];

    for (case_name, error, expected_disposition, expected_detail) in cases {
        // Act
        let actual_disposition = error.disposition();
        let actual_refusal = error.refusal_detail();
        let actual_member = error.member_source();
        let actual_downcast = error.downcast_member_source::<SyntheticClockMemberError>();
        let actual_std_source = error.source();

        // Assert
        assert_eq!(actual_disposition, expected_disposition, "{case_name}");
        assert_eq!(actual_refusal, Some(&expected_detail), "{case_name}");
        assert!(actual_member.is_none(), "{case_name}");
        assert!(actual_downcast.is_none(), "{case_name}");
        assert!(actual_std_source.is_none(), "{case_name}");
    }
} // clock_error_new_and_inspectors_expose_disposition_and_refusal_detail_without_member_source

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-CAUSE-FROM-MEMBER-ERROR, BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-NONE, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-SOME, BRANCH-CLOCK-ERROR-DOWNCAST-MATCH, BRANCH-CLOCK-ERROR-DOWNCAST-TYPE-MISMATCH, BRANCH-CLOCK-ERROR-SOURCE-MEMBER
/// Contract: member-sourced ClockError preserves the boxed member error unchanged across member_source(), downcast_member_source(), and Error::source(), reports None for refusal_detail() and mismatched target downcasts, and satisfies outer equality.
/// Arrange: PreEffectFailure ClockError wrapping SyntheticClockMemberError (RetryBackoffWait, code 409), an independent PreEffectFailure outer ClockError, and an independent expected SyntheticClockMemberError.
/// Act: inspect disposition(), refusal_detail(), member_source(), matched and mismatched downcast_member_source(), and Error::source().
/// Assert: outer ClockError equals expected_outer, disposition is PreEffectFailure, refusal_detail is None, member_source renders canonical Display text and downcasts to expected_member with None nested source, matched downcast equals expected_member, mismatched ClockDeclarationError downcast is None, and Error::source downcasts to expected_member.
#[test]
fn clock_error_member_source_inspectors_and_downcast_preserve_typed_member_error_fidelity() {
    // Arrange
    let error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                operation: Some(ClockOperationKind::RetryBackoffWait),
                diagnostic_code: Some(409_u32),
            }),
        )),
    });
    let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let expected_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(409_u32),
    });

    // Act
    let actual_disposition = error.disposition();
    let actual_refusal = error.refusal_detail();
    let borrowed_member = error.member_source();
    let matched_downcast = error.downcast_member_source::<SyntheticClockMemberError>();
    let mismatched_downcast = error.downcast_member_source::<ClockDeclarationError>();
    let std_source_downcast = error
        .source()
        .and_then(|source| source.downcast_ref::<SyntheticClockMemberError>());

    // Assert
    assert_eq!(error, expected_outer);
    assert_eq!(actual_disposition, ClockDisposition::PreEffectFailure);
    assert_eq!(actual_refusal, None);
    assert_eq!(
        borrowed_member.map(ToString::to_string).as_deref(),
        Some("synthetic clock member error on retry_backoff_wait (code 409)")
    );
    assert_eq!(
        borrowed_member.and_then(|source| source.downcast_ref::<SyntheticClockMemberError>()),
        Some(&expected_member)
    );
    assert!(borrowed_member.and_then(Error::source).is_none());
    assert_eq!(matched_downcast, Some(&expected_member));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(std_source_downcast, Some(&expected_member));
} // clock_error_member_source_inspectors_and_downcast_preserve_typed_member_error_fidelity

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: ClockDisposition, ClockProductSlot, and ClockRefusalKind derive total Ord matching their ALL slices.
/// Arrange: ALL slices of ClockDisposition, ClockProductSlot, and ClockRefusalKind.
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
    assert_ord(&ClockDisposition::ALL);
    assert_ord(&ClockProductSlot::ALL);
    assert_ord(&ClockRefusalKind::ALL);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
