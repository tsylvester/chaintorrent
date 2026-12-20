//! Unit tests for disposition narrowing, receipt-slot conversions, refusal-detail/cause projections and `Display`, and `test-support` builders in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_fencing_token, build_observed_service_settlement,
    build_observed_settlement_outcome,
};

use crate::declaration::{LifecycleIdentifier, LifecycleInputSlot, LifecycleOperationKind};

use super::{
    LifecycleCauseKind, LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleError,
    LifecycleErrorCause, LifecycleErrorConstructionErrorOverrides,
    LifecycleErrorConstructorParamsOverrides, LifecycleErrorInvariantViolation,
    LifecycleErrorPartsOverrides, LifecycleErrorVerifiedParamsOverrides,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleRefusalDetail, LifecycleRefusalKind, LifecycleVerifiedPreCustodyRefusalDetail,
    SampleLifecycleMemberErrorOverrides, build_lifecycle_error,
    build_lifecycle_error_construction_error, build_lifecycle_error_constructor_params,
    build_lifecycle_error_parts, build_lifecycle_error_verified_params,
    build_sample_lifecycle_member_error,
};

/// Covers: IC-03, XA-04, BRANCH-DISPOSITION-NARROW-PRE-CUSTODY
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery, narrow to PreCustody, and widen back preserving spelling identity.
/// Arrange: (ValueRefusal, PreCustody::ValueRefusal) and (PreEffectFailure, PreCustody::PreEffectFailure).
/// Act: evaluate admits_single_use_recovery, into_narrowing, and into_disposition.
/// Assert: admits_single_use_recovery is true, into_narrowing returns PreCustody(pre), and pre.into_disposition() equals the original disposition with identical name().
#[test]
fn pre_custody_dispositions_admit_recovery_narrow_and_widen_preserving_spelling() {
    // Arrange
    let cases = [
        (
            LifecycleDisposition::ValueRefusal,
            LifecyclePreCustodyDisposition::ValueRefusal,
        ),
        (
            LifecycleDisposition::PreEffectFailure,
            LifecyclePreCustodyDisposition::PreEffectFailure,
        ),
    ];

    // Act & Assert
    for (disposition, expected_pre) in cases {
        assert!(disposition.admits_single_use_recovery());
        assert_eq!(
            disposition.into_narrowing(),
            LifecycleDispositionNarrowing::PreCustody(expected_pre)
        );
        assert_eq!(expected_pre.into_disposition(), disposition);
        assert_eq!(expected_pre.name(), disposition.name());
    }
} // pre_custody_dispositions_admit_recovery_narrow_and_widen_preserving_spelling

/// Covers: IC-03, XA-04, BRANCH-DISPOSITION-NARROW-AFTER-CUSTODY-HANDOFF
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure forbid single-use recovery, narrow to AfterCustodyHandoff, and widen back preserving spelling identity.
/// Arrange: (SettledPostEffectFailure, PostCustody::SettledPostEffect) and (AmbiguousInFlightFailure, PostCustody::AmbiguousInFlight).
/// Act: evaluate admits_single_use_recovery, into_narrowing, and into_disposition.
/// Assert: admits_single_use_recovery is false, into_narrowing returns AfterCustodyHandoff(post), and post.into_disposition() equals the original disposition with identical name().
#[test]
fn post_custody_dispositions_forbid_recovery_narrow_and_widen_preserving_spelling() {
    // Arrange
    let cases = [
        (
            LifecycleDisposition::SettledPostEffectFailure,
            LifecyclePostCustodyDisposition::SettledPostEffect,
        ),
        (
            LifecycleDisposition::AmbiguousInFlightFailure,
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
        ),
    ];

    // Act & Assert
    for (disposition, expected_post) in cases {
        assert!(!disposition.admits_single_use_recovery());
        assert_eq!(
            disposition.into_narrowing(),
            LifecycleDispositionNarrowing::AfterCustodyHandoff(expected_post)
        );
        assert_eq!(expected_post.into_disposition(), disposition);
        assert_eq!(expected_post.name(), disposition.name());
    }
} // post_custody_dispositions_forbid_recovery_narrow_and_widen_preserving_spelling

/// Covers: SI-06, IC-03, BRANCH-RECEIPT-SLOT-INPUT-CONVERSION
/// Contract: LifecycleReceiptSlot::from_input_slot and From<LifecycleInputSlot> bijectively map Command and Authorization and project back via input_slot.
/// Arrange: both LifecycleInputSlot variants (Command and Authorization).
/// Act: convert through from_input_slot and From::from, then project via input_slot().
/// Assert: Command and Authorization map bijectively and input_slot() returns Some(original).
#[test]
fn receipt_slot_converts_input_slots_bijectively() {
    // Arrange
    let cases = [
        (LifecycleInputSlot::Command, LifecycleReceiptSlot::Command),
        (
            LifecycleInputSlot::Authorization,
            LifecycleReceiptSlot::Authorization,
        ),
    ];

    // Act & Assert
    for (input_slot, expected_receipt_slot) in cases {
        assert_eq!(
            LifecycleReceiptSlot::from_input_slot(input_slot),
            expected_receipt_slot
        );
        assert_eq!(
            LifecycleReceiptSlot::from(input_slot),
            expected_receipt_slot
        );
        assert_eq!(expected_receipt_slot.input_slot(), Some(input_slot));
    }
} // receipt_slot_converts_input_slots_bijectively

/// Covers: SI-06, IC-03, BRANCH-RECEIPT-SLOT-OUTCOME-NONE
/// Contract: LifecycleReceiptSlot::Outcome corresponds to no LifecycleInputSlot and returns None from input_slot().
/// Arrange: LifecycleReceiptSlot::Outcome.
/// Act: call input_slot().
/// Assert: returns None.
#[test]
fn receipt_slot_outcome_projects_to_no_input_slot() {
    // Arrange
    let slot = LifecycleReceiptSlot::Outcome;

    // Act
    let projected = slot.input_slot();

    // Assert
    assert_eq!(projected, None);
} // receipt_slot_outcome_projects_to_no_input_slot

/// Covers: SI-06, IC-03, XA-04, BRANCH-REFUSAL-DETAIL-PROJECTIONS-AND-DISPLAY
/// Contract: verified pre-custody refusal details, full refusal details, and error causes project exact kinds, refusal names, widenings, borrowed views, and canonical identifier-only Display text.
/// Arrange: all five LifecycleVerifiedPreCustodyRefusalDetail variants, a ReplayedFailure with a built ObservedSettlementOutcome, and both LifecycleErrorCause variants.
/// Act: evaluate kind(), refusal_name(), into_refusal_detail(), Display, and LifecycleErrorCause::kind() / as_ref().
/// Assert: kinds, refusal names, widened values, cause refs, and canonical identifier Display strings match exact expectations.
#[test]
fn refusal_details_and_causes_project_kinds_widenings_and_canonical_display() {
    // Arrange
    let pre_cases = [
        (
            LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Authorization,
            },
            LifecycleRefusalKind::ReceiptFormRefusal,
            LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Authorization,
            },
            "receipt_form_refusal(expected_slot=authorization)",
        ),
        (
            LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::WindowsService,
            },
            LifecycleRefusalKind::UnselectedIdentifier,
            LifecycleRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::WindowsService,
            },
            "unselected_identifier(identifier=windows_service)",
        ),
        (
            LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
            LifecycleRefusalKind::LiveLeaseConflict,
            LifecycleRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
            LifecycleRefusalKind::KeyPayloadMismatch,
            LifecycleRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            LifecycleVerifiedPreCustodyRefusalDetail::AlreadyClaimedSingleUseOutput,
            LifecycleRefusalKind::AlreadyClaimedSingleUseOutput,
            LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let replayed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(9_u64),
                },
            )),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let replayed_detail = LifecycleRefusalDetail::ReplayedFailure {
        outcome: replayed_outcome,
    };
    let member_cause = LifecycleErrorCause::MemberSource(Box::new(
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides::default()),
    ));
    let refusal_cause = LifecycleErrorCause::RefusalDetail(replayed_detail.clone());

    // Act & Assert
    for (verified, expected_kind, expected_full, expected_display) in pre_cases {
        assert_eq!(verified.kind(), expected_kind);
        assert_eq!(verified.refusal_name(), expected_kind.name());
        assert_eq!(verified.to_string(), expected_display);
        let widened = verified.into_refusal_detail();
        assert_eq!(widened, expected_full);
        assert_eq!(widened.kind(), expected_kind);
        assert_eq!(widened.refusal_name(), expected_kind.name());
        assert_eq!(widened.to_string(), expected_display);
    }

    assert_eq!(
        replayed_detail.kind(),
        LifecycleRefusalKind::ReplayedFailure
    );
    assert_eq!(
        replayed_detail.refusal_name(),
        LifecycleRefusalKind::ReplayedFailure.name()
    );
    assert_eq!(
        replayed_detail.to_string(),
        "replayed_failure(record_version=v1, fencing_token=9, fact_kind=reverted_on_service_state)"
    );

    assert_eq!(member_cause.kind(), LifecycleCauseKind::MemberSource);
    assert_eq!(
        member_cause.as_ref().kind(),
        LifecycleCauseKind::MemberSource
    );
    assert_eq!(refusal_cause.kind(), LifecycleCauseKind::RefusalDetail);
    assert_eq!(
        refusal_cause.as_ref().kind(),
        LifecycleCauseKind::RefusalDetail
    );
} // refusal_details_and_causes_project_kinds_widenings_and_canonical_display

/// Covers: SI-06, IC-03, XA-04, BRANCH-TEST-SUPPORT-BUILDERS
/// Contract: test-support builders supply valid deterministic fixtures, align default unconsumed_authorization presence with (disposition, cause) unless overridden, and construct real LifecycleError and LifecycleErrorConstructionError instances.
/// Arrange: default and overridden builder inputs across all six test-support builders.
/// Act: invoke build_sample_lifecycle_member_error, build_lifecycle_error_verified_params, build_lifecycle_error_constructor_params, build_lifecycle_error, build_lifecycle_error_parts, and build_lifecycle_error_construction_error.
/// Assert: pre-custody builders default to Some(authorization), post-custody and ReplayedFailure default to None, explicit Some(None) clears authorization, and construction-error builder produces real validated errors.
#[test]
fn test_support_builders_align_defaults_and_honor_overrides() {
    // Arrange
    let replayed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act
    let sample =
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides::default());
    let verified = LifecycleError::new(build_lifecycle_error_verified_params(
        LifecycleErrorVerifiedParamsOverrides::default(),
    ));
    let constructor_params = build_lifecycle_error_constructor_params(
        LifecycleErrorConstructorParamsOverrides::default(),
    );
    let pre_default = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides::default());
    let post_default = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });
    let replayed_default = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::ReplayedFailure {
                outcome: replayed_outcome,
            },
        )),
        ..Default::default()
    });
    let explicit_none = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        unconsumed_authorization: Some(None),
        ..Default::default()
    });
    let parts_post = build_lifecycle_error_parts(LifecycleErrorPartsOverrides {
        disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let construction_err = build_lifecycle_error_construction_error(
        LifecycleErrorConstructionErrorOverrides::default(),
    );

    // Assert
    assert_eq!(sample.adapter, LifecycleIdentifier::Systemd);
    assert_eq!(sample.operation, LifecycleOperationKind::InstallService);
    assert_eq!(
        sample.to_string(),
        "sample lifecycle member error (adapter=systemd, operation=install_service)"
    );
    assert!(verified.has_unconsumed_authorization());
    assert_eq!(
        constructor_params.disposition,
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(
        constructor_params.cause.kind(),
        LifecycleCauseKind::MemberSource
    );
    assert!(constructor_params.unconsumed_authorization.is_some());
    assert!(pre_default.has_unconsumed_authorization());
    assert!(!post_default.has_unconsumed_authorization());
    assert!(!replayed_default.has_unconsumed_authorization());
    assert!(!explicit_none.has_unconsumed_authorization());
    assert!(parts_post.unconsumed_authorization.is_none());
    assert_eq!(
        construction_err.reason(),
        LifecycleErrorInvariantViolation::PostCustodyDisposition {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
        }
    );
} // test_support_builders_align_defaults_and_honor_overrides
