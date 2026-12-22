//! Unit tests for [`PublisherProofError`] constructors, accessors, opaque-source downcasting, and recovery classification in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofIdentifier, PublisherProofPurpose,
};

use super::{
    PublisherProofDisposition, PublisherProofError, PublisherProofErrorCauseKind,
    PublisherProofMemberSourceErrorParams, PublisherProofMemberSourceErrorParamsOverrides,
    PublisherProofRecoveryAction, PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
    PublisherProofRefusalErrorParamsOverrides, SamplePublisherProofMemberError,
    SamplePublisherProofMemberErrorOverrides, build_publisher_proof_member_source_error,
    build_publisher_proof_member_source_error_params, build_publisher_proof_refusal_error,
    build_publisher_proof_refusal_error_params, build_sample_publisher_proof_member_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateMemberError {
    code: u32,
}

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate_member_error(code={})", self.code)
    }
}

impl Error for AlternateMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PC-01, XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE
/// Contract: PublisherProofError::from_member_source moves params.source unchanged into private MemberSource storage, preserving disposition and recording Some(member_identifier), with Send + Sync + 'static bounds.
/// Arrange: PublisherProofMemberSourceErrorParams built with PreEffectFailure, Provenance, and SamplePublisherProofMemberError(4202).
/// Act: construct PublisherProofError::from_member_source(params) and assert thread-safety bounds on owned error types.
/// Assert: disposition, Some(member_identifier), cause_kind, and downcast concrete member error all equal the supplied inputs.
#[test]
fn from_member_source_moves_opaque_source_and_records_member_identifier() {
    // Arrange
    assert_send_sync_static::<PublisherProofError>();
    assert_send_sync_static::<PublisherProofRefusalDetail>();
    assert_send_sync_static::<PublisherProofMemberSourceErrorParams>();
    assert_send_sync_static::<PublisherProofRefusalErrorParams>();
    assert_send_sync_static::<SamplePublisherProofMemberError>();

    let sample =
        build_sample_publisher_proof_member_error(SamplePublisherProofMemberErrorOverrides {
            detail_code: Some(4_202),
        });
    let params = build_publisher_proof_member_source_error_params(
        PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::PreEffectFailure),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: Some(Box::new(sample)),
        },
    );

    // Act
    let error = PublisherProofError::from_member_source(params);

    // Assert
    assert_eq!(
        error.disposition(),
        PublisherProofDisposition::PreEffectFailure
    );
    assert_eq!(
        error.member_identifier(),
        Some(PublisherProofIdentifier::Provenance)
    );
    assert_eq!(
        error.cause_kind(),
        PublisherProofErrorCauseKind::MemberSource
    );
    assert_eq!(
        error.downcast_member_source_ref::<SamplePublisherProofMemberError>(),
        Some(&sample)
    );
} // from_member_source_moves_opaque_source_and_records_member_identifier

/// Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-FROM-REFUSAL-DETAIL
/// Contract: PublisherProofError::from_refusal_detail moves params.detail unchanged into private RefusalDetail storage, preserving disposition and optional member_identifier (Some and None).
/// Arrange: two PublisherProofRefusalErrorParams values — one with Some(MaintainerOauth) and ProvenanceRequired, one with None and AuthorityPostureMismatch.
/// Act: construct both errors via PublisherProofError::from_refusal_detail.
/// Assert: both errors preserve disposition, optional member_identifier, RefusalDetail cause_kind, and exact carried refusal detail.
#[test]
fn from_refusal_detail_moves_detail_and_preserves_optional_member_identifier() {
    // Arrange
    let detail_with_member = PublisherProofRefusalDetail::ProvenanceRequired {
        availability: PackageProvenanceAvailability::Available,
        presented_identifier: PublisherProofIdentifier::MaintainerOauth,
    };
    let detail_without_member = PublisherProofRefusalDetail::AuthorityPostureMismatch {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    };
    let with_member_params =
        build_publisher_proof_refusal_error_params(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(Some(PublisherProofIdentifier::MaintainerOauth)),
            detail: Some(detail_with_member.clone()),
        });
    let without_member_params =
        build_publisher_proof_refusal_error_params(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(None),
            detail: Some(detail_without_member.clone()),
        });

    // Act
    let with_member = PublisherProofError::from_refusal_detail(with_member_params);
    let without_member = PublisherProofError::from_refusal_detail(without_member_params);

    // Assert
    assert_eq!(
        with_member.disposition(),
        PublisherProofDisposition::ValueRefusal
    );
    assert_eq!(
        with_member.member_identifier(),
        Some(PublisherProofIdentifier::MaintainerOauth)
    );
    assert_eq!(
        with_member.cause_kind(),
        PublisherProofErrorCauseKind::RefusalDetail
    );
    assert_eq!(with_member.refusal_detail(), Some(&detail_with_member));

    assert_eq!(
        without_member.disposition(),
        PublisherProofDisposition::ValueRefusal
    );
    assert_eq!(without_member.member_identifier(), None);
    assert_eq!(
        without_member.cause_kind(),
        PublisherProofErrorCauseKind::RefusalDetail
    );
    assert_eq!(
        without_member.refusal_detail(),
        Some(&detail_without_member)
    );
} // from_refusal_detail_moves_detail_and_preserves_optional_member_identifier

/// Covers: XA-04, BRANCH-ERROR-ACCESSORS-MEMBER-SOURCE
/// Contract: accessors on a MemberSource PublisherProofError return stored disposition, Some(member_identifier), MemberSource cause_kind, Some(source.as_ref()), and None for refusal_detail.
/// Arrange: build_publisher_proof_member_source_error carrying default SamplePublisherProofMemberError.
/// Act: query disposition(), member_identifier(), cause_kind(), member_source(), and refusal_detail().
/// Assert: metadata matches defaults, member_source() yields Some matching sample Display text, and refusal_detail() is None.
#[test]
fn accessors_on_member_source_error_expose_metadata_and_opaque_borrow() {
    // Arrange
    let expected_sample = build_sample_publisher_proof_member_error(
        SamplePublisherProofMemberErrorOverrides::default(),
    );
    let error = build_publisher_proof_member_source_error(
        PublisherProofMemberSourceErrorParamsOverrides::default(),
    );

    // Act
    let disposition = error.disposition();
    let member_identifier = error.member_identifier();
    let cause_kind = error.cause_kind();
    let member_source_text = error.member_source().map(ToString::to_string);
    let refusal_detail = error.refusal_detail();

    // Assert
    assert_eq!(disposition, PublisherProofDisposition::ValueRefusal);
    assert_eq!(
        member_identifier,
        Some(PublisherProofIdentifier::Provenance)
    );
    assert_eq!(cause_kind, PublisherProofErrorCauseKind::MemberSource);
    assert_eq!(member_source_text, Some(expected_sample.to_string()));
    assert_eq!(refusal_detail, None);
} // accessors_on_member_source_error_expose_metadata_and_opaque_borrow

/// Covers: PC-01, PC-03, XA-04, BRANCH-ERROR-ACCESSORS-REFUSAL-DETAIL
/// Contract: accessors on a RefusalDetail PublisherProofError return stored disposition, stored member_identifier, RefusalDetail cause_kind, None for member_source, and Some(&detail) for refusal_detail.
/// Arrange: build_publisher_proof_refusal_error with default InsufficientProofStrength detail.
/// Act: query disposition(), member_identifier(), cause_kind(), member_source(), and refusal_detail().
/// Assert: metadata matches defaults, member_source() is None, and refusal_detail() returns Some(&InsufficientProofStrength).
#[test]
fn accessors_on_refusal_detail_error_expose_metadata_and_detail_borrow() {
    // Arrange
    let error =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides::default());
    let expected_detail = PublisherProofRefusalDetail::InsufficientProofStrength {
        minimum_proof_class: ClaimProofClassIdentifier::Provenance,
        presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
    };

    // Act
    let disposition = error.disposition();
    let member_identifier = error.member_identifier();
    let cause_kind = error.cause_kind();
    let member_source_is_none = error.member_source().is_none();
    let refusal_detail = error.refusal_detail();

    // Assert
    assert_eq!(disposition, PublisherProofDisposition::ValueRefusal);
    assert_eq!(
        member_identifier,
        Some(PublisherProofIdentifier::MaintainerOauth)
    );
    assert_eq!(cause_kind, PublisherProofErrorCauseKind::RefusalDetail);
    assert!(member_source_is_none);
    assert_eq!(refusal_detail, Some(&expected_detail));
} // accessors_on_refusal_detail_error_expose_metadata_and_detail_borrow

/// Covers: XA-04, BRANCH-ERROR-DOWNCAST-MATCH
/// Contract: downcast_member_source_ref::<E> returns Some(&E) when self holds MemberSource(source) whose concrete boxed type equals E.
/// Arrange: MemberSource error carrying SamplePublisherProofMemberError { detail_code: 9_001 }.
/// Act: invoke downcast_member_source_ref::<SamplePublisherProofMemberError>().
/// Assert: returns Some(&SamplePublisherProofMemberError { detail_code: 9_001 }).
#[test]
fn downcast_member_source_ref_returns_some_on_matching_concrete_type() {
    // Arrange
    let expected =
        build_sample_publisher_proof_member_error(SamplePublisherProofMemberErrorOverrides {
            detail_code: Some(9_001),
        });
    let error =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            source: Some(Box::new(expected)),
            ..Default::default()
        });

    // Act
    let recovered = error.downcast_member_source_ref::<SamplePublisherProofMemberError>();

    // Assert
    assert_eq!(recovered, Some(&expected));
} // downcast_member_source_ref_returns_some_on_matching_concrete_type

/// Covers: XA-04, BRANCH-ERROR-DOWNCAST-MISMATCH-OR-REFUSAL
/// Contract: downcast_member_source_ref::<E> returns None when MemberSource holds a different concrete type or when self holds RefusalDetail(_).
/// Arrange: one MemberSource error holding SamplePublisherProofMemberError and one RefusalDetail error.
/// Act: downcast the MemberSource error to AlternateMemberError and downcast the RefusalDetail error to SamplePublisherProofMemberError.
/// Assert: both calls return None.
#[test]
fn downcast_member_source_ref_returns_none_on_type_mismatch_or_refusal_detail() {
    // Arrange
    let member_error = build_publisher_proof_member_source_error(
        PublisherProofMemberSourceErrorParamsOverrides::default(),
    );
    let refusal_error =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides::default());

    // Act
    let wrong_type = member_error.downcast_member_source_ref::<AlternateMemberError>();
    let from_refusal =
        refusal_error.downcast_member_source_ref::<SamplePublisherProofMemberError>();

    // Assert
    assert_eq!(wrong_type, None);
    assert_eq!(from_refusal, None);
} // downcast_member_source_ref_returns_none_on_type_mismatch_or_refusal_detail

/// Covers: XA-04, BRANCH-ERROR-RECOVERY-MEMBER-VALUE-REFUSAL
/// Contract: recovery_action() on MemberSource(_) with ValueRefusal returns ReauthenticateAndResubmitProof.
/// Arrange: MemberSource error with PublisherProofDisposition::ValueRefusal.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::ReauthenticateAndResubmitProof.
#[test]
fn recovery_action_for_member_source_value_refusal_directs_resubmission() {
    // Arrange
    let error =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            ..Default::default()
        });

    // Act
    let action = error.recovery_action();

    // Assert
    assert_eq!(
        action,
        PublisherProofRecoveryAction::ReauthenticateAndResubmitProof
    );
} // recovery_action_for_member_source_value_refusal_directs_resubmission

/// Covers: XA-04, BRANCH-ERROR-RECOVERY-MEMBER-PRE-EFFECT
/// Contract: recovery_action() on MemberSource(_) with PreEffectFailure returns RetrySafelyWithBackoff.
/// Arrange: MemberSource error with PublisherProofDisposition::PreEffectFailure.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::RetrySafelyWithBackoff.
#[test]
fn recovery_action_for_member_source_pre_effect_directs_backoff_retry() {
    // Arrange
    let error =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::PreEffectFailure),
            ..Default::default()
        });

    // Act
    let action = error.recovery_action();

    // Assert
    assert_eq!(action, PublisherProofRecoveryAction::RetrySafelyWithBackoff);
} // recovery_action_for_member_source_pre_effect_directs_backoff_retry

/// Covers: XA-04, BRANCH-ERROR-RECOVERY-MEMBER-POST-OR-AMBIGUOUS
/// Contract: recovery_action() on MemberSource(_) with SettledPostEffectFailure or AmbiguousInFlightFailure returns InspectSettledOutcomeAndEscalate.
/// Arrange: two MemberSource errors with SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Act: invoke recovery_action() on both.
/// Assert: both return PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate.
#[test]
fn recovery_action_for_member_source_post_or_ambiguous_directs_escalation() {
    // Arrange
    let settled =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::SettledPostEffectFailure),
            ..Default::default()
        });
    let ambiguous =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        });

    // Act
    let settled_action = settled.recovery_action();
    let ambiguous_action = ambiguous.recovery_action();

    // Assert
    assert_eq!(
        settled_action,
        PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate
    );
    assert_eq!(
        ambiguous_action,
        PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate
    );
} // recovery_action_for_member_source_post_or_ambiguous_directs_escalation

/// Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-RECOVERY-DELEGATE-REFUSAL
/// Contract: recovery_action() on RefusalDetail(detail) delegates directly to detail.recovery_action() regardless of outer disposition.
/// Arrange: RefusalDetail errors with PreEffectFailure outer disposition carrying AuthorityPostureMismatch, ProvenanceRequired, and LiveLeaseConflict.
/// Act: invoke recovery_action() on each PublisherProofError.
/// Assert: the errors return CorrectAuthorityPosture, ProvideStrongerProvenanceProof, and RetrySafelyWithBackoff respectively.
#[test]
fn recovery_action_for_refusal_detail_delegates_to_detail() {
    // Arrange
    let details = [
        PublisherProofRefusalDetail::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::EscrowClaim,
            expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        },
        PublisherProofRefusalDetail::ProvenanceRequired {
            availability: PackageProvenanceAvailability::Available,
            presented_identifier: PublisherProofIdentifier::MaintainerOauth,
        },
        PublisherProofRefusalDetail::LiveLeaseConflict,
    ];
    let errors: Vec<PublisherProofError> = details
        .into_iter()
        .map(|detail| {
            build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
                disposition: Some(PublisherProofDisposition::PreEffectFailure),
                detail: Some(detail),
                ..Default::default()
            })
        })
        .collect();

    // Act
    let actual: Vec<PublisherProofRecoveryAction> = errors
        .iter()
        .map(PublisherProofError::recovery_action)
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            PublisherProofRecoveryAction::CorrectAuthorityPosture,
            PublisherProofRecoveryAction::ProvideStrongerProvenanceProof,
            PublisherProofRecoveryAction::RetrySafelyWithBackoff,
        ]
    );
} // recovery_action_for_refusal_detail_delegates_to_detail
