//! Unit tests for [`PublisherProofError`] outer `PartialEq`/`Eq`, `std::error::Error::source`, and secret-free `Display`/`Debug` formatting in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofDeclarationError,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier, PublisherProofInputSlot,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};

use super::{
    PublisherProofDisposition, PublisherProofMemberSourceErrorParamsOverrides,
    PublisherProofRefusalDetail, PublisherProofRefusalErrorParamsOverrides,
    SamplePublisherProofMemberError, SamplePublisherProofMemberErrorOverrides,
    build_publisher_proof_member_source_error, build_publisher_proof_refusal_error,
    build_sample_publisher_proof_member_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateTraitTestMemberError {
    code: u32,
}

impl Display for AlternateTraitTestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate_trait_test_member_error(code={})", self.code)
    }
}

impl Error for AlternateTraitTestMemberError {}

/// Covers: XA-04, BRANCH-ERROR-EQ-OUTER-MISMATCH
/// Contract: PartialEq::eq returns false whenever disposition, member_identifier, or cause_kind differs between two PublisherProofError values.
/// Arrange: a baseline MemberSource error, variants differing in disposition, member_identifier, and cause_kind (RefusalDetail), plus two RefusalDetail errors differing only in Some vs None member_identifier.
/// Act: compare each mismatched pair using ==.
/// Assert: every mismatched comparison returns false (including symmetric mixed-cause comparisons).
#[test]
fn partial_eq_rejects_mismatched_outer_fields_or_mixed_causes() {
    // Arrange
    let baseline =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: None,
        });
    let diff_disposition =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::PreEffectFailure),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: None,
        });
    let diff_member =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            source: None,
        });
    let refusal_same_outer =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(Some(PublisherProofIdentifier::Provenance)),
            detail: None,
        });
    let refusal_none_member =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(None),
            detail: None,
        });

    // Act
    let eq_diff_disposition = baseline == diff_disposition;
    let eq_diff_member = baseline == diff_member;
    let eq_mixed_lhs = baseline == refusal_same_outer;
    let eq_mixed_rhs = refusal_same_outer == baseline;
    let eq_some_vs_none_member = refusal_same_outer == refusal_none_member;

    // Assert
    assert!(!eq_diff_disposition);
    assert!(!eq_diff_member);
    assert!(!eq_mixed_lhs);
    assert!(!eq_mixed_rhs);
    assert!(!eq_some_vs_none_member);
} // partial_eq_rejects_mismatched_outer_fields_or_mixed_causes

/// Covers: XA-04, BRANCH-ERROR-EQ-MEMBER-SOURCES
/// Contract: PartialEq::eq returns true for two MemberSource errors with equal disposition and member_identifier, stopping at the opaque source boundary while each concrete source remains independently downcastable.
/// Arrange: two MemberSource errors with identical ValueRefusal and Provenance outer metadata but distinct boxed concrete errors.
/// Act: compare outer errors via == and downcast each opaque source separately.
/// Assert: outer errors compare equal while concrete downcasts distinguish SamplePublisherProofMemberError(10) from AlternateTraitTestMemberError(20).
#[test]
fn partial_eq_stops_at_opaque_member_source_boundary_for_matching_outer_fields() {
    // Arrange
    let sample =
        build_sample_publisher_proof_member_error(SamplePublisherProofMemberErrorOverrides {
            detail_code: Some(10),
        });
    let alternate = AlternateTraitTestMemberError { code: 20 };
    let first =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: Some(Box::new(sample)),
        });
    let second =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: Some(Box::new(alternate)),
        });

    // Act
    let outer_equal = first == second;
    let first_downcast = first.downcast_member_source_ref::<SamplePublisherProofMemberError>();
    let second_downcast = second.downcast_member_source_ref::<AlternateTraitTestMemberError>();

    // Assert
    assert!(outer_equal);
    assert_eq!(first_downcast, Some(&sample));
    assert_eq!(second_downcast, Some(&alternate));
} // partial_eq_stops_at_opaque_member_source_boundary_for_matching_outer_fields

/// Covers: PC-01, PC-03, XA-04, BRANCH-ERROR-EQ-REFUSAL-DETAILS
/// Contract: PartialEq::eq compares carried PublisherProofRefusalDetail values across all fields when outer disposition and member_identifier match.
/// Arrange: two identical RefusalDetail errors and one RefusalDetail error with the same outer fields but a different refusal detail.
/// Act: compare the matching pair and the differing pair via ==.
/// Assert: matching pair compares equal and differing pair compares unequal.
#[test]
fn partial_eq_compares_carried_refusal_details_when_outer_fields_match() {
    // Arrange
    let first =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides::default());
    let second =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides::default());
    let different_detail =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            detail: Some(PublisherProofRefusalDetail::KeyPayloadMismatch),
            ..Default::default()
        });

    // Act
    let same_equal = first == second;
    let diff_equal = first == different_detail;

    // Assert
    assert!(same_equal);
    assert!(!diff_equal);
} // partial_eq_compares_carried_refusal_details_when_outer_fields_match

/// Covers: XA-04, BRANCH-ERROR-SOURCE-MEMBER
/// Contract: std::error::Error::source on MemberSource(source) returns Some(source.as_ref()) downcastable to the concrete member error type.
/// Arrange: MemberSource error carrying SamplePublisherProofMemberError { detail_code: 5_555 }.
/// Act: invoke Error::source(&error) and downcast the returned trait object reference.
/// Assert: Error::source returns Some and downcasts to SamplePublisherProofMemberError { detail_code: 5_555 }.
#[test]
fn error_source_surfaces_opaque_member_source_unchanged() {
    // Arrange
    let expected =
        build_sample_publisher_proof_member_error(SamplePublisherProofMemberErrorOverrides {
            detail_code: Some(5_555),
        });
    let error =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            source: Some(Box::new(expected)),
            ..Default::default()
        });

    // Act
    let downcast = error
        .source()
        .and_then(|src| src.downcast_ref::<SamplePublisherProofMemberError>());

    // Assert
    assert_eq!(downcast, Some(&expected));
} // error_source_surfaces_opaque_member_source_unchanged

/// Covers: XA-04, BRANCH-ERROR-SOURCE-DECLARATION
/// Contract: std::error::Error::source on RefusalDetail(Declaration(inner)) returns Some(inner) downcastable to PublisherProofDeclarationError.
/// Arrange: RefusalDetail error wrapping PublisherProofDeclarationError::NonCanonicalReencoding.
/// Act: invoke Error::source(&error) and downcast to PublisherProofDeclarationError.
/// Assert: Error::source returns Some(&PublisherProofDeclarationError::NonCanonicalReencoding).
#[test]
fn error_source_surfaces_wrapped_declaration_error_unchanged() {
    // Arrange
    let inner = PublisherProofDeclarationError::NonCanonicalReencoding;
    let error = build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
        detail: Some(PublisherProofRefusalDetail::Declaration(inner.clone())),
        ..Default::default()
    });

    // Act
    let downcast = error
        .source()
        .and_then(|src| src.downcast_ref::<PublisherProofDeclarationError>());

    // Assert
    assert_eq!(downcast, Some(&inner));
} // error_source_surfaces_wrapped_declaration_error_unchanged

/// Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns None for all ten non-Declaration PublisherProofRefusalDetail variants.
/// Arrange: every non-Declaration PublisherProofRefusalDetail variant wrapped in PublisherProofError.
/// Act: invoke Error::source(&error) on each error and collect is_none() results.
/// Assert: all ten calls return true for is_none().
#[test]
fn error_source_returns_none_for_every_non_declaration_refusal_detail() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let errors = [
        PublisherProofRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublisherProofInputSlot::Evidence,
            expected_form: PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            actual_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
        PublisherProofRefusalDetail::UnselectedIdentifier {
            identifier: PublisherProofIdentifier::Provenance,
        },
        PublisherProofRefusalDetail::ReplayedFailure { outcome },
        PublisherProofRefusalDetail::LiveLeaseConflict,
        PublisherProofRefusalDetail::KeyPayloadMismatch,
        PublisherProofRefusalDetail::AlreadyClaimedSingleUseOutput,
        PublisherProofRefusalDetail::InsufficientProofStrength {
            minimum_proof_class: ClaimProofClassIdentifier::Provenance,
            presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
        },
        PublisherProofRefusalDetail::ProvenanceRequired {
            availability: PackageProvenanceAvailability::Available,
            presented_identifier: PublisherProofIdentifier::MaintainerOauth,
        },
        PublisherProofRefusalDetail::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::ExplicitPublishing,
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        },
        PublisherProofRefusalDetail::EmittedVerdictFormMismatch {
            expected_form: PublisherProofVerdictFormDescriptor::Provenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            actual_form: PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
    ]
    .map(|detail| {
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            detail: Some(detail),
            ..Default::default()
        })
    });

    // Act
    let source_absent: Vec<bool> = errors
        .iter()
        .map(|error| error.source().is_none())
        .collect();

    // Assert
    assert_eq!(source_absent, vec![true; 10]);
} // error_source_returns_none_for_every_non_declaration_refusal_detail

/// Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Display and Debug on PublisherProofError render capability "publisher_proof", optional member_identifier name(), disposition name(), cause text, and recovery_action name() with zero secret material and zero bypass wording.
/// Arrange: one MemberSource error (with member_identifier) and two RefusalDetail errors (with Some and None member_identifier).
/// Act: format all three via Display and Debug.
/// Assert: every formatted output contains "publisher_proof", disposition spelling, recovery_action spelling, expected member/cause text, and omits bypass words ("bypass", "skip", "disable").
#[test]
fn display_and_debug_render_secret_free_diagnostics_without_bypass_hints() {
    // Arrange
    let member_error =
        build_publisher_proof_member_source_error(PublisherProofMemberSourceErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::PreEffectFailure),
            member_identifier: Some(PublisherProofIdentifier::Provenance),
            source: Some(Box::new(build_sample_publisher_proof_member_error(
                SamplePublisherProofMemberErrorOverrides {
                    detail_code: Some(7_707),
                },
            ))),
        });
    let refusal_with_member =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(Some(PublisherProofIdentifier::MaintainerOauth)),
            detail: Some(PublisherProofRefusalDetail::ProvenanceRequired {
                availability: PackageProvenanceAvailability::Available,
                presented_identifier: PublisherProofIdentifier::MaintainerOauth,
            }),
        });
    let refusal_without_member =
        build_publisher_proof_refusal_error(PublisherProofRefusalErrorParamsOverrides {
            disposition: Some(PublisherProofDisposition::ValueRefusal),
            member_identifier: Some(None),
            detail: Some(PublisherProofRefusalDetail::AuthorityPostureMismatch {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            }),
        });

    // Act
    let member_display = member_error.to_string();
    let member_debug = format!("{member_error:?}");
    let with_member_display = refusal_with_member.to_string();
    let with_member_debug = format!("{refusal_with_member:?}");
    let without_member_display = refusal_without_member.to_string();
    let without_member_debug = format!("{refusal_without_member:?}");

    // Assert
    for rendered in [&member_display, &member_debug] {
        assert!(rendered.contains("publisher_proof"));
        assert!(rendered.contains("provenance"));
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("retry_safely_with_backoff"));
        assert!(rendered.contains("7707"));
    }
    for rendered in [&with_member_display, &with_member_debug] {
        assert!(rendered.contains("publisher_proof"));
        assert!(rendered.contains("maintainer_oauth"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("provenance_required"));
        assert!(rendered.contains("provide_stronger_provenance_proof"));
    }
    for rendered in [&without_member_display, &without_member_debug] {
        assert!(rendered.contains("publisher_proof"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("authority_posture_mismatch"));
        assert!(rendered.contains("correct_authority_posture"));
    }
    assert!(without_member_display.contains("member=none"));
    assert!(without_member_debug.contains("member_identifier: None"));

    for rendered in [
        &member_display,
        &member_debug,
        &with_member_display,
        &with_member_debug,
        &without_member_display,
        &without_member_debug,
    ] {
        let lower = rendered.to_ascii_lowercase();
        assert!(!lower.contains("bypass"));
        assert!(!lower.contains("skip"));
        assert!(!lower.contains("disable"));
    }
} // display_and_debug_render_secret_free_diagnostics_without_bypass_hints
