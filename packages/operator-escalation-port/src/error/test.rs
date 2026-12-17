//! Unit tests for closed-set `Ord` ordering, [`super::OperatorEscalationDisposition`], [`super::OperatorEscalationReplayDisposition`], [`super::OperatorEscalationCauseKind`], [`super::OperatorEscalationRefusalKind`], [`super::OperatorEscalationRefusalDetail`], [`super::OperatorEscalationErrorCause`], and [`super::OperatorEscalationErrorValidationError`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
    OperatorEscalationDomain, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
};

use super::{
    OperatorEscalationCauseKind, OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorValidationError, OperatorEscalationRefusalDetail,
    OperatorEscalationRefusalKind, OperatorEscalationReplayDisposition,
};

fn project_closed_set_order<T: Copy + Ord>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
) -> (bool, usize, Vec<T>) {
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let spellings: BTreeSet<&'static str> = all.iter().copied().map(name_fn).collect();
    let reversed_into_set: BTreeSet<T> = all.iter().copied().rev().collect();
    let collected: Vec<T> = reversed_into_set.into_iter().collect();
    (strictly_ascending, spellings.len(), collected)
}

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: OperatorEscalationDisposition::ALL, OperatorEscalationReplayDisposition::ALL, OperatorEscalationCauseKind::ALL, and OperatorEscalationRefusalKind::ALL order strictly ascending under Ord, carry distinct spellings, and round-trip identically through BTreeSet.
/// Arrange: ALL slices of OperatorEscalationDisposition, OperatorEscalationReplayDisposition, OperatorEscalationCauseKind, and OperatorEscalationRefusalKind.
/// Act: compare adjacent ALL pairs under Ord, collect spellings into BTreeSet, and insert reversed ALL slices into BTreeSet.
/// Assert: every ALL slice is strictly ascending, all spellings within each set are distinct, and BTreeSet iteration equals ALL.
#[test]
fn closed_sets_order_strictly_ascending_and_have_distinct_spellings() {
    // Arrange
    let dispositions = &OperatorEscalationDisposition::ALL;
    let replay_dispositions = &OperatorEscalationReplayDisposition::ALL;
    let cause_kinds = &OperatorEscalationCauseKind::ALL;
    let refusal_kinds = &OperatorEscalationRefusalKind::ALL;

    // Act
    let disposition_order =
        project_closed_set_order(dispositions, OperatorEscalationDisposition::name);
    let replay_disposition_order = project_closed_set_order(
        replay_dispositions,
        OperatorEscalationReplayDisposition::name,
    );
    let cause_order = project_closed_set_order(cause_kinds, OperatorEscalationCauseKind::name);
    let refusal_order =
        project_closed_set_order(refusal_kinds, OperatorEscalationRefusalKind::name);

    // Assert
    assert!(disposition_order.0);
    assert_eq!(disposition_order.1, dispositions.len());
    assert_eq!(disposition_order.2.as_slice(), dispositions);
    assert!(replay_disposition_order.0);
    assert_eq!(replay_disposition_order.1, replay_dispositions.len());
    assert_eq!(replay_disposition_order.2.as_slice(), replay_dispositions);
    assert!(cause_order.0);
    assert_eq!(cause_order.1, cause_kinds.len());
    assert_eq!(cause_order.2.as_slice(), cause_kinds);
    assert!(refusal_order.0);
    assert_eq!(refusal_order.1, refusal_kinds.len());
    assert_eq!(refusal_order.2.as_slice(), refusal_kinds);
} // closed_sets_order_strictly_ascending_and_have_distinct_spellings

/// Covers: XA-04, BRANCH-DISPOSITION-NAME-SPELLING, BRANCH-DISPOSITION-PRE-EFFECT-TRUE, BRANCH-DISPOSITION-PRE-EFFECT-FALSE
/// Contract: OperatorEscalationDisposition::name returns each variant's canonical snake-case spelling and is_pre_effect returns true exclusively on ValueRefusal and PreEffectFailure.
/// Arrange: four-row table pairing each OperatorEscalationDisposition variant with its independent literal spelling and pre-effect boolean.
/// Act: evaluate name() and is_pre_effect() on every row.
/// Assert: name() matches the independent snake-case literal and is_pre_effect() matches true for ValueRefusal/PreEffectFailure and false for SettledPostEffectFailure/AmbiguousInFlightFailure.
#[test]
fn disposition_name_and_is_pre_effect_classify_every_variant() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-NAME-SPELLING + BRANCH-DISPOSITION-PRE-EFFECT-TRUE (ValueRefusal)",
            OperatorEscalationDisposition::ValueRefusal,
            "value_refusal",
            true,
        ),
        (
            "BRANCH-DISPOSITION-NAME-SPELLING + BRANCH-DISPOSITION-PRE-EFFECT-TRUE (PreEffectFailure)",
            OperatorEscalationDisposition::PreEffectFailure,
            "pre_effect_failure",
            true,
        ),
        (
            "BRANCH-DISPOSITION-NAME-SPELLING + BRANCH-DISPOSITION-PRE-EFFECT-FALSE (SettledPostEffectFailure)",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            false,
        ),
        (
            "BRANCH-DISPOSITION-NAME-SPELLING + BRANCH-DISPOSITION-PRE-EFFECT-FALSE (AmbiguousInFlightFailure)",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            false,
        ),
    ];

    // Act
    let evaluated = cases.map(
        |(case_name, disposition, expected_spelling, expected_pre_effect)| {
            (
                case_name,
                disposition.name(),
                disposition.is_pre_effect(),
                expected_spelling,
                expected_pre_effect,
            )
        },
    );

    // Assert
    for (case_name, actual_spelling, actual_pre_effect, expected_spelling, expected_pre_effect) in
        evaluated
    {
        assert_eq!(
            actual_spelling, expected_spelling,
            "{case_name} spelling mismatch"
        );
        assert_eq!(
            actual_pre_effect, expected_pre_effect,
            "{case_name} is_pre_effect mismatch"
        );
    }
} // disposition_name_and_is_pre_effect_classify_every_variant

/// Covers: XA-04, BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE, BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE
/// Contract: OperatorEscalationDisposition::admits_refusal_kind admits only the eight boundary-compatible (disposition, refusal_kind) pairs and rejects all sixteen contradictory or unsettled in-flight pairs.
/// Arrange: exhaustive 24-row table covering every (OperatorEscalationDisposition, OperatorEscalationRefusalKind) pair with its expected admission boolean.
/// Act: evaluate admits_refusal_kind across all 24 rows.
/// Assert: all 24 pairs are covered and each pair returns its exact expected boolean.
#[test]
fn disposition_admits_refusal_kind_partitions_all_twenty_four_pairs() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: ValueRefusal + ReceiptForm",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::ReceiptForm,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: ValueRefusal + UnselectedMember",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::UnselectedMember,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: ValueRefusal + ReplayedSettlement",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::ReplayedSettlement,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: ValueRefusal + LiveLease",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::LiveLease,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: ValueRefusal + KeyPayload",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::KeyPayload,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: ValueRefusal + AlreadyClaimedOutput",
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: PreEffectFailure + ReceiptForm",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::ReceiptForm,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: PreEffectFailure + UnselectedMember",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::UnselectedMember,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: PreEffectFailure + ReplayedSettlement",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::ReplayedSettlement,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: PreEffectFailure + LiveLease",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::LiveLease,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: PreEffectFailure + KeyPayload",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::KeyPayload,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: PreEffectFailure + AlreadyClaimedOutput",
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: SettledPostEffectFailure + ReceiptForm",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::ReceiptForm,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: SettledPostEffectFailure + UnselectedMember",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::UnselectedMember,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: SettledPostEffectFailure + ReplayedSettlement",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::ReplayedSettlement,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: SettledPostEffectFailure + LiveLease",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::LiveLease,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: SettledPostEffectFailure + KeyPayload",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::KeyPayload,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE: SettledPostEffectFailure + AlreadyClaimedOutput",
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + ReceiptForm",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::ReceiptForm,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + UnselectedMember",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::UnselectedMember,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + ReplayedSettlement",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::ReplayedSettlement,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + LiveLease",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::LiveLease,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + KeyPayload",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::KeyPayload,
            false,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE: AmbiguousInFlightFailure + AlreadyClaimedOutput",
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            false,
        ),
    ];

    // Act
    let evaluated = cases.map(|(case_name, disposition, refusal_kind, expected)| {
        (
            case_name,
            disposition.admits_refusal_kind(refusal_kind),
            expected,
        )
    });

    // Assert
    assert_eq!(
        evaluated.len(),
        OperatorEscalationDisposition::ALL.len() * OperatorEscalationRefusalKind::ALL.len()
    );
    for (case_name, actual, expected) in evaluated {
        assert_eq!(actual, expected, "{case_name}");
    }
} // disposition_admits_refusal_kind_partitions_all_twenty_four_pairs

/// Covers: XA-04, BRANCH-CAUSE-KIND-NAME-SPELLING, BRANCH-REFUSAL-KIND-NAME-SPELLING, BRANCH-REFUSAL-DETAIL-KIND-AND-NAME
/// Contract: OperatorEscalationCauseKind::name, OperatorEscalationRefusalKind::name, and OperatorEscalationRefusalDetail::{kind, name} project every variant to its exact canonical identifier and snake-case spelling.
/// Arrange: both OperatorEscalationCauseKind variants and all six OperatorEscalationRefusalDetail variants (building ReplayedFailure from an ObservedSettlementOutcome).
/// Act: evaluate name() on both cause kinds and kind() plus name() across all six refusal details.
/// Assert: cause kinds map to "member_source" and "refusal_detail", and all six refusal details match their exact OperatorEscalationRefusalKind and snake-case literal spelling.
#[test]
fn cause_kind_refusal_kind_and_refusal_detail_project_canonical_spellings() {
    // Arrange
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cause_cases = [
        (
            "BRANCH-CAUSE-KIND-NAME-SPELLING: MemberSource",
            OperatorEscalationCauseKind::MemberSource,
            "member_source",
        ),
        (
            "BRANCH-CAUSE-KIND-NAME-SPELLING: RefusalDetail",
            OperatorEscalationCauseKind::RefusalDetail,
            "refusal_detail",
        ),
    ];
    let refusal_cases = [
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: ReceiptFormRefusal",
            OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            },
            OperatorEscalationRefusalKind::ReceiptForm,
            "receipt_form_refusal",
        ),
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: UnselectedIdentifier",
            OperatorEscalationRefusalDetail::UnselectedIdentifier {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
            OperatorEscalationRefusalKind::UnselectedMember,
            "unselected_identifier",
        ),
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: ReplayedFailure",
            OperatorEscalationRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            OperatorEscalationRefusalKind::ReplayedSettlement,
            "replayed_failure",
        ),
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: LiveLeaseConflict",
            OperatorEscalationRefusalDetail::LiveLeaseConflict,
            OperatorEscalationRefusalKind::LiveLease,
            "live_lease_conflict",
        ),
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: KeyPayloadMismatch",
            OperatorEscalationRefusalDetail::KeyPayloadMismatch,
            OperatorEscalationRefusalKind::KeyPayload,
            "key_payload_mismatch",
        ),
        (
            "BRANCH-REFUSAL-KIND-NAME-SPELLING + BRANCH-REFUSAL-DETAIL-KIND-AND-NAME: AlreadyClaimedSingleUseOutput",
            OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    let evaluated_causes = cause_cases.map(|(case_name, cause_kind, expected_spelling)| {
        (case_name, cause_kind.name(), expected_spelling)
    });
    let evaluated_refusals =
        refusal_cases.map(|(case_name, detail, expected_kind, expected_spelling)| {
            let actual_kind = detail.kind();
            (
                case_name,
                actual_kind,
                actual_kind.name(),
                detail.name(),
                expected_kind,
                expected_spelling,
            )
        });

    // Assert
    for (case_name, actual_spelling, expected_spelling) in evaluated_causes {
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
    }
    for (
        case_name,
        actual_kind,
        actual_kind_spelling,
        actual_detail_spelling,
        expected_kind,
        expected_spelling,
    ) in evaluated_refusals
    {
        assert_eq!(actual_kind, expected_kind, "{case_name} kind");
        assert_eq!(
            actual_kind_spelling, expected_spelling,
            "{case_name} kind.name"
        );
        assert_eq!(
            actual_detail_spelling, expected_spelling,
            "{case_name} detail.name"
        );
    }
} // cause_kind_refusal_kind_and_refusal_detail_project_canonical_spellings

/// Covers: XA-04, BRANCH-CAUSE-INSPECT-MEMBER-SOURCE, BRANCH-CAUSE-INSPECT-REFUSAL-DETAIL, BRANCH-CAUSE-DEBUG-SECRET-FREE
/// Contract: OperatorEscalationErrorCause exposes typed member_source and refusal_detail borrows, and Debug formats MemberSource with the fixed "<opaque_member_source>" sentinel without invoking Debug on the boxed payload while formatting RefusalDetail structurally.
/// Arrange: MemberSource wrapping UnknownIdentifierName carrying "UNTRUSTED_DEBUG_SENTINEL_PAYLOAD" (which appears in the inner error's own Debug) and RefusalDetail carrying ReceiptFormRefusal.
/// Act: inspect kind(), refusal_detail(), member_source(), and format!("{cause:?}") on both causes.
/// Assert: MemberSource reports MemberSource kind, None refusal_detail, downcasts back to the exact inner error, and formats Debug as "MemberSource(\"<opaque_member_source>\")" with zero inner payload text, while RefusalDetail reports RefusalDetail kind, Some(&detail), None member_source, and structural Debug text.
#[test]
fn error_cause_inspects_and_formats_member_source_and_refusal_detail_secret_free() {
    // Arrange
    let expected_inner = OperatorEscalationDeclarationError::UnknownIdentifierName {
        domain: OperatorEscalationDomain::RecoveryAction,
        unrecognized_name: "UNTRUSTED_DEBUG_SENTINEL_PAYLOAD".to_owned(),
    };
    let member_cause = OperatorEscalationErrorCause::MemberSource(Box::new(expected_inner.clone()));
    let expected_detail = OperatorEscalationRefusalDetail::ReceiptFormRefusal {
        expected_slot: OperatorEscalationInputSlot::IncidentAlert,
        received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
    };
    let refusal_cause = OperatorEscalationErrorCause::RefusalDetail(expected_detail.clone());

    // Act
    let member_debug = format!("{member_cause:?}");
    let refusal_debug = format!("{refusal_cause:?}");
    let recovered_inner = member_cause
        .member_source()
        .and_then(|err| err.downcast_ref::<OperatorEscalationDeclarationError>());

    // Assert
    assert_eq!(
        member_cause.kind(),
        OperatorEscalationCauseKind::MemberSource
    );
    assert_eq!(member_cause.refusal_detail(), None);
    assert_eq!(recovered_inner, Some(&expected_inner));
    assert_eq!(member_debug, "MemberSource(\"<opaque_member_source>\")");
    assert!(!member_debug.contains("UNTRUSTED_DEBUG_SENTINEL_PAYLOAD"));

    assert_eq!(
        refusal_cause.kind(),
        OperatorEscalationCauseKind::RefusalDetail
    );
    assert_eq!(refusal_cause.refusal_detail(), Some(&expected_detail));
    assert!(refusal_cause.member_source().is_none());
    assert!(refusal_debug.contains("RefusalDetail"));
    assert!(refusal_debug.contains("EvmProtocolCompensationAlert"));
} // error_cause_inspects_and_formats_member_source_and_refusal_detail_secret_free

/// Covers: XA-04, BRANCH-CAUSE-EQ-BOTH-MEMBER-SOURCES, BRANCH-CAUSE-EQ-BOTH-REFUSAL-DETAILS, BRANCH-CAUSE-EQ-DISTINCT-ARMS
/// Contract: OperatorEscalationErrorCause::eq treats any two MemberSource arms as outer-equal, compares RefusalDetail arms by value, and returns false across distinct arms in both directions.
/// Arrange: two MemberSource causes holding distinct underlying error types and two distinct RefusalDetail causes plus a matching clone.
/// Act: evaluate PartialEq::eq across same-arm and cross-arm pairs.
/// Assert: both MemberSource causes compare equal, identical RefusalDetail causes compare equal, differing RefusalDetail causes compare unequal, and both cross-arm directions compare unequal.
#[test]
fn error_cause_outer_equality_matches_member_sources_compares_refusals_and_separates_arms() {
    // Arrange
    let first_member = OperatorEscalationErrorCause::MemberSource(Box::new(
        OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
    ));
    let second_member = OperatorEscalationErrorCause::MemberSource(Box::new(
        boundary_wrappers::secret_wrapper::SecretWrapperError::EmptyDigestKey,
    ));
    let lease_refusal = OperatorEscalationErrorCause::RefusalDetail(
        OperatorEscalationRefusalDetail::LiveLeaseConflict,
    );
    let matching_lease_refusal = OperatorEscalationErrorCause::RefusalDetail(
        OperatorEscalationRefusalDetail::LiveLeaseConflict,
    );
    let key_mismatch_refusal = OperatorEscalationErrorCause::RefusalDetail(
        OperatorEscalationRefusalDetail::KeyPayloadMismatch,
    );

    // Act
    let both_members_equal = first_member == second_member;
    let same_refusals_equal = lease_refusal == matching_lease_refusal;
    let distinct_refusals_equal = lease_refusal == key_mismatch_refusal;
    let member_vs_refusal_equal = first_member == lease_refusal;
    let refusal_vs_member_equal = lease_refusal == first_member;

    // Assert
    assert!(both_members_equal);
    assert!(same_refusals_equal);
    assert!(!distinct_refusals_equal);
    assert!(!member_vs_refusal_equal);
    assert!(!refusal_vs_member_equal);
} // error_cause_outer_equality_matches_member_sources_compares_refusals_and_separates_arms

/// Covers: XA-04, BRANCH-VALIDATION-ERROR-DISPLAY, BRANCH-VALIDATION-ERROR-SOURCE-NONE
/// Contract: OperatorEscalationErrorValidationError formats both variants from canonical identifier spellings alone via Display and returns None from std::error::Error::source.
/// Arrange: IncompatibleRefusalDisposition and UnexpectedMemberOnUnselectedIdentifier.
/// Act: format each variant via to_string() and call Error::source().
/// Assert: each Display string equals its exact secret-free diagnostic message over canonical identifier spellings, and source() is None on both variants.
#[test]
fn validation_error_formats_secret_free_display_and_reports_no_error_source() {
    // Arrange
    let incompatible = OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition {
        disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
        refusal_kind: OperatorEscalationRefusalKind::ReceiptForm,
    };
    let unexpected_member =
        OperatorEscalationErrorValidationError::UnexpectedMemberOnUnselectedIdentifier {
            context_identifier: OperatorEscalationIdentifier::Ipc,
            refusal_identifier: OperatorEscalationIdentifier::Ipc,
        };

    // Act
    let incompatible_text = incompatible.to_string();
    let incompatible_source = incompatible.source();
    let unexpected_member_text = unexpected_member.to_string();
    let unexpected_member_source = unexpected_member.source();

    // Assert
    assert_eq!(
        incompatible_text,
        "operator_escalation disposition ambiguous_in_flight_failure does not admit refusal detail receipt_form_refusal"
    );
    assert!(incompatible_source.is_none());

    assert_eq!(
        unexpected_member_text,
        "operator_escalation unselected_identifier refusal for member operator_escalation_ipc rejects unexpected active context member operator_escalation_ipc"
    );
    assert!(unexpected_member_source.is_none());
} // validation_error_formats_secret_free_display_and_reports_no_error_source
