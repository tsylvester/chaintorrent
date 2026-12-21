//! Unit tests for [`super::RedirectLiveRefusalDetail`], [`super::RedirectRefusalDetail`], and [`super::RedirectErrorCause`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{RedirectDeclarationError, RedirectIdentifier};

use super::interface::{
    RedirectErrorAdmissionError, RedirectErrorCause, RedirectErrorCauseKind,
    RedirectLiveRefusalDetail, RedirectReceiptSlot, RedirectRefusalDetail,
    RedirectRefusalDetailNarrowing, RedirectRefusalKind,
};
use super::mock::{SampleRedirectMemberErrorOverrides, build_sample_redirect_member_error};

/// Covers: SI-07, IC-06, XA-04, BRANCH-REFUSAL-DETAIL-KIND-AND-DECLARATION-ERROR, BRANCH-REFUSAL-DETAIL-LIVE-WIDEN-AND-NARROW
/// Contract: every RedirectLiveRefusalDetail variant projects its exact RedirectRefusalKind and Option<&RedirectDeclarationError>, widens infallibly into RedirectRefusalDetail with replayed_outcome() == None, and narrows back to Live(live).
/// Arrange: all five RedirectLiveRefusalDetail variants including ReceiptFormRefusal with both Some(RedirectDeclarationError) and None.
/// Act: evaluate kind(), declaration_error(), into_refusal_detail(), replayed_outcome(), and into_narrowing() on every variant.
/// Assert: kind and declaration_error match on both live and widened enums, replayed_outcome is None, and into_narrowing recovers the exact Live variant.
#[test]
fn live_refusal_details_classify_project_widen_and_narrow() {
    // Arrange
    let decl_err = RedirectDeclarationError::UnexpectedPriorSnapshotForApply;
    let cases = [
        (
            RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::InputPriorSnapshot,
                declaration_error: Some(decl_err.clone()),
            },
            RedirectRefusalKind::ReceiptFormRefusal,
            Some(decl_err),
        ),
        (
            RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::OutputOperation,
                declaration_error: None,
            },
            RedirectRefusalKind::ReceiptFormRefusal,
            None,
        ),
        (
            RedirectLiveRefusalDetail::UnselectedIdentifier {
                identifier: RedirectIdentifier::Npm,
            },
            RedirectRefusalKind::UnselectedIdentifier,
            None,
        ),
        (
            RedirectLiveRefusalDetail::LiveLeaseConflict,
            RedirectRefusalKind::LiveLeaseConflict,
            None,
        ),
        (
            RedirectLiveRefusalDetail::KeyPayloadMismatch,
            RedirectRefusalKind::KeyPayloadMismatch,
            None,
        ),
        (
            RedirectLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
            RedirectRefusalKind::AlreadyClaimedSingleUseOutput,
            None,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(live, _, _)| {
            let live_kind = live.kind();
            let live_decl = live.declaration_error().cloned();
            let widened = live.clone().into_refusal_detail();
            let widened_kind = widened.kind();
            let widened_decl = widened.declaration_error().cloned();
            let replayed = widened.replayed_outcome().cloned();
            let narrowed = widened.into_narrowing();
            (
                live_kind,
                live_decl,
                widened_kind,
                widened_decl,
                replayed,
                narrowed,
            )
        })
        .collect();

    // Assert
    for (
        (live, expected_kind, expected_decl),
        (live_kind, live_decl, widened_kind, widened_decl, replayed, narrowed),
    ) in cases.into_iter().zip(results)
    {
        assert_eq!(live_kind, expected_kind);
        assert_eq!(live_decl, expected_decl);
        assert_eq!(widened_kind, expected_kind);
        assert_eq!(widened_decl, expected_decl);
        assert_eq!(replayed, None);
        assert_eq!(narrowed, RedirectRefusalDetailNarrowing::Live(live));
    }
} // live_refusal_details_classify_project_widen_and_narrow

/// Covers: IC-06, XA-04, BRANCH-REFUSAL-DETAIL-KIND-AND-DECLARATION-ERROR, BRANCH-REFUSAL-DETAIL-REPLAYED-OUTCOME-AND-NARROW
/// Contract: RedirectRefusalDetail::ReplayedFailure projects ReplayedFailure kind, declaration_error() == None, replayed_outcome() == Some(&outcome), and narrows to ReplayedFailure(outcome).
/// Arrange: an ObservedSettlementOutcome built via boundary_wrappers::idempotency_primitives builder.
/// Act: construct RedirectRefusalDetail::ReplayedFailure, inspect kind(), declaration_error(), and replayed_outcome(), and narrow via into_narrowing().
/// Assert: kind equals ReplayedFailure, declaration_error is None, replayed_outcome borrows the exact outcome, and into_narrowing yields ReplayedFailure(outcome).
#[test]
fn replayed_failure_refusal_detail_projects_outcome_and_narrows() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let detail = RedirectRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    // Act
    let kind = detail.kind();
    let decl_err = detail.declaration_error().cloned();
    let borrowed_outcome = detail.replayed_outcome().cloned();
    let narrowed = detail.into_narrowing();

    // Assert
    assert_eq!(kind, RedirectRefusalKind::ReplayedFailure);
    assert_eq!(decl_err, None);
    assert_eq!(borrowed_outcome, Some(outcome.clone()));
    assert_eq!(
        narrowed,
        RedirectRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // replayed_failure_refusal_detail_projects_outcome_and_narrows

/// Covers: SI-07, XA-04, BRANCH-CAUSE-MEMBER-SOURCE-INSPECT-AND-DOWNCAST-HIT, BRANCH-CAUSE-MEMBER-SOURCE-DOWNCAST-MISS
/// Contract: RedirectErrorCause::MemberSource reports MemberSource cause kind, None refusal detail, Some member_source, Some(&E) on matching downcast, and None on mismatched downcast.
/// Arrange: a SampleRedirectMemberError fixture boxed inside RedirectErrorCause::MemberSource.
/// Act: evaluate cause_kind(), refusal_detail(), member_source(), downcast_member_source::<SampleRedirectMemberError>(), and downcast_member_source::<RedirectErrorAdmissionError>().
/// Assert: cause_kind is MemberSource, refusal_detail is None, member_source is Some, matching downcast recovers the exact SampleRedirectMemberError, and mismatched downcast returns None.
#[test]
fn error_cause_member_source_inspects_and_downcasts_matching_type_only() {
    // Arrange
    let expected_member = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(502_u16),
        message: Some("atomic_npmrc_rename_failed".to_owned()),
    });
    let cause = RedirectErrorCause::MemberSource(Box::new(expected_member.clone()));

    // Act
    let kind = cause.cause_kind();
    let refusal = cause.refusal_detail().cloned();
    let has_member_source = cause.member_source().is_some();
    let matched = cause
        .downcast_member_source::<super::mock::SampleRedirectMemberError>()
        .cloned();
    let missed = cause.downcast_member_source::<RedirectErrorAdmissionError>();

    // Assert
    assert_eq!(kind, RedirectErrorCauseKind::MemberSource);
    assert_eq!(refusal, None);
    assert!(has_member_source);
    assert_eq!(matched, Some(expected_member));
    assert_eq!(missed, None);
} // error_cause_member_source_inspects_and_downcasts_matching_type_only

/// Covers: IC-06, XA-04, BRANCH-CAUSE-REFUSAL-DETAIL-INSPECT
/// Contract: RedirectErrorCause::RefusalDetail reports RefusalDetail cause kind, Some(&detail), and None for member_source and downcast_member_source.
/// Arrange: RedirectErrorCause::RefusalDetail carrying KeyPayloadMismatch.
/// Act: evaluate cause_kind(), refusal_detail(), member_source(), and downcast_member_source::<SampleRedirectMemberError>().
/// Assert: cause_kind is RefusalDetail, refusal_detail matches KeyPayloadMismatch, and member_source and downcast return None.
#[test]
fn error_cause_refusal_detail_reports_detail_and_none_for_member_source() {
    // Arrange
    let cause = RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::KeyPayloadMismatch);

    // Act
    let kind = cause.cause_kind();
    let detail = cause.refusal_detail().cloned();
    let member = cause.member_source();
    let downcast = cause.downcast_member_source::<super::mock::SampleRedirectMemberError>();

    // Assert
    assert_eq!(kind, RedirectErrorCauseKind::RefusalDetail);
    assert_eq!(detail, Some(RedirectRefusalDetail::KeyPayloadMismatch));
    assert!(member.is_none());
    assert_eq!(downcast, None);
} // error_cause_refusal_detail_reports_detail_and_none_for_member_source

/// Covers: SI-07, XA-04, BRANCH-CAUSE-STRUCTURAL-EQUALITY
/// Contract: RedirectErrorCause::eq treats any two MemberSource values as structurally equal, compares RefusalDetail values structurally, and returns false on mixed arms.
/// Arrange: two MemberSource causes carrying distinct SampleRedirectMemberError codes, two equal RefusalDetail causes, and one distinct RefusalDetail cause.
/// Act: evaluate equality across matching, distinct, and mixed RedirectErrorCause pairs.
/// Assert: both MemberSource causes compare equal, equal RefusalDetail causes compare equal, distinct RefusalDetail causes compare unequal, and MemberSource vs RefusalDetail compares unequal in both directions.
#[test]
fn error_cause_structural_equality_ignores_opaque_member_payload_and_compares_refusal_details() {
    // Arrange
    let member_a = RedirectErrorCause::MemberSource(Box::new(build_sample_redirect_member_error(
        SampleRedirectMemberErrorOverrides {
            code: Some(101_u16),
            message: Some("first_member_failure".to_owned()),
        },
    )));
    let member_b = RedirectErrorCause::MemberSource(Box::new(build_sample_redirect_member_error(
        SampleRedirectMemberErrorOverrides {
            code: Some(202_u16),
            message: Some("second_member_failure".to_owned()),
        },
    )));
    let refusal_a = RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::LiveLeaseConflict);
    let refusal_b = RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::LiveLeaseConflict);
    let refusal_c = RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::KeyPayloadMismatch);

    // Act
    let member_eq = member_a == member_b;
    let refusal_same_eq = refusal_a == refusal_b;
    let refusal_diff_eq = refusal_a == refusal_c;
    let mixed_left_eq = member_a == refusal_a;
    let mixed_right_eq = refusal_a == member_b;

    // Assert
    assert!(member_eq);
    assert!(refusal_same_eq);
    assert!(!refusal_diff_eq);
    assert!(!mixed_left_eq);
    assert!(!mixed_right_eq);
} // error_cause_structural_equality_ignores_opaque_member_payload_and_compares_refusal_details
