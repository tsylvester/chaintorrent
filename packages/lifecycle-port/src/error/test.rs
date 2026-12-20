//! Unit tests for closed-set ordering and unit-identifier spellings, `Display`, known-name admission, and unknown-name refusals in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use crate::declaration::{LifecycleIdentifier, LifecycleOperationKind};

use super::{
    LifecycleCauseKind, LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleErrorDomain,
    LifecycleErrorIdentifierError, LifecycleErrorInvariantViolation,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleRecoveryAction, LifecycleRefusalKind, LifecycleVerifiedPreCustodyRefusalDetail,
    SampleLifecycleMemberErrorOverrides, build_sample_lifecycle_member_error,
};

fn assert_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for window in all.windows(2) {
        assert!(
            window[0] < window[1],
            "expected {:?} < {:?}",
            window[0],
            window[1]
        );
    }
    let reversed_set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed_set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SI-06, IC-03, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every parameterless error identifier ALL slice is strictly ascending under derived Ord and BTreeSet reproduces ALL.
/// Arrange: ALL slices of all eight parameterless closed-set identifier enums.
/// Act: compare adjacent pairs under Ord and collect reversed ALL into BTreeSet.
/// Assert: every ALL slice is strictly ascending and BTreeSet iteration equals ALL verbatim.
#[test]
fn unit_identifiers_all_slices_are_strictly_ascending_under_ord() {
    // Arrange
    let domains = LifecycleErrorDomain::ALL;
    let dispositions = LifecycleDisposition::ALL;
    let pre_dispositions = LifecyclePreCustodyDisposition::ALL;
    let post_dispositions = LifecyclePostCustodyDisposition::ALL;
    let slots = LifecycleReceiptSlot::ALL;
    let cause_kinds = LifecycleCauseKind::ALL;
    let refusal_kinds = LifecycleRefusalKind::ALL;
    let recovery_actions = LifecycleRecoveryAction::ALL;

    // Act & Assert
    assert_strictly_ascending(&domains);
    assert_strictly_ascending(&dispositions);
    assert_strictly_ascending(&pre_dispositions);
    assert_strictly_ascending(&post_dispositions);
    assert_strictly_ascending(&slots);
    assert_strictly_ascending(&cause_kinds);
    assert_strictly_ascending(&refusal_kinds);
    assert_strictly_ascending(&recovery_actions);
} // unit_identifiers_all_slices_are_strictly_ascending_under_ord

/// Covers: SI-06, IC-03, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed sets order deterministically by variant in declared order then by fields in declared order.
/// Arrange: ordered representative slices for LifecycleDispositionNarrowing, LifecycleErrorInvariantViolation, LifecycleVerifiedPreCustodyRefusalDetail, and SampleLifecycleMemberError.
/// Act: compare adjacent variants and same-variant field pairs under Ord and collect reversed slices into BTreeSet.
/// Assert: every representative slice is strictly ascending under Ord and BTreeSet reproduces it.
#[test]
fn parameterized_closed_sets_order_by_variant_then_fields() {
    // Arrange
    let narrowings = [
        LifecycleDispositionNarrowing::PreCustody(LifecyclePreCustodyDisposition::ValueRefusal),
        LifecycleDispositionNarrowing::PreCustody(LifecyclePreCustodyDisposition::PreEffectFailure),
        LifecycleDispositionNarrowing::AfterCustodyHandoff(
            LifecyclePostCustodyDisposition::SettledPostEffect,
        ),
        LifecycleDispositionNarrowing::AfterCustodyHandoff(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
        ),
    ];
    let violations = [
        LifecycleErrorInvariantViolation::PostCustodyDisposition {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
        },
        LifecycleErrorInvariantViolation::PostCustodyDisposition {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
        },
        LifecycleErrorInvariantViolation::ReplayedFailure {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
        },
        LifecycleErrorInvariantViolation::ReplayedFailure {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
        },
    ];
    let verified_details = [
        LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
            expected_slot: LifecycleReceiptSlot::Command,
        },
        LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
            expected_slot: LifecycleReceiptSlot::Outcome,
        },
        LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
            identifier: LifecycleIdentifier::Systemd,
        },
        LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
            identifier: LifecycleIdentifier::ScheduledTask,
        },
        LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
        LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
        LifecycleVerifiedPreCustodyRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let sample_errors = [
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
            adapter: Some(LifecycleIdentifier::Systemd),
            operation: Some(LifecycleOperationKind::AcquireLock),
        }),
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
            adapter: Some(LifecycleIdentifier::Systemd),
            operation: Some(LifecycleOperationKind::InstallService),
        }),
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
            adapter: Some(LifecycleIdentifier::Launchd),
            operation: Some(LifecycleOperationKind::AcquireLock),
        }),
    ];

    // Act & Assert
    assert_strictly_ascending(&narrowings);
    assert_strictly_ascending(&violations);
    assert_strictly_ascending(&verified_details);
    assert_strictly_ascending(&sample_errors);
} // parameterized_closed_sets_order_by_variant_then_fields

/// Covers: SI-06, IC-03, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed error identifier maps to its distinct canonical lowercase snake-case spelling, writes it verbatim in Display, and round-trips through try_from_name and TryFrom<&str>.
/// Arrange: expected (variant, spelling) tables for all eight closed unit identifier enums.
/// Act: evaluate name(), to_string(), try_from_name(), and TryFrom::try_from() across every table entry.
/// Assert: spellings match the contract, are distinct within each enum, Display equals name(), and boundary admission returns Ok(variant).
#[test]
fn unit_identifiers_spellings_display_and_known_name_admission_round_trip() {
    // Arrange
    let domain_cases = [
        (LifecycleErrorDomain::Domain, "domain"),
        (LifecycleErrorDomain::Disposition, "disposition"),
        (
            LifecycleErrorDomain::PreCustodyDisposition,
            "pre_custody_disposition",
        ),
        (
            LifecycleErrorDomain::PostCustodyDisposition,
            "post_custody_disposition",
        ),
        (LifecycleErrorDomain::ReceiptSlot, "receipt_slot"),
        (LifecycleErrorDomain::CauseKind, "cause_kind"),
        (LifecycleErrorDomain::RefusalKind, "refusal_kind"),
        (LifecycleErrorDomain::RecoveryAction, "recovery_action"),
    ];
    let disposition_cases = [
        (LifecycleDisposition::ValueRefusal, "value_refusal"),
        (LifecycleDisposition::PreEffectFailure, "pre_effect_failure"),
        (
            LifecycleDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            LifecycleDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let pre_cases = [
        (
            LifecyclePreCustodyDisposition::ValueRefusal,
            "value_refusal",
        ),
        (
            LifecyclePreCustodyDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
    ];
    let post_cases = [
        (
            LifecyclePostCustodyDisposition::SettledPostEffect,
            "settled_post_effect_failure",
        ),
        (
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            "ambiguous_in_flight_failure",
        ),
    ];
    let slot_cases = [
        (LifecycleReceiptSlot::Command, "command"),
        (LifecycleReceiptSlot::Authorization, "authorization"),
        (LifecycleReceiptSlot::Outcome, "outcome"),
    ];
    let cause_cases = [
        (LifecycleCauseKind::MemberSource, "member_source"),
        (LifecycleCauseKind::RefusalDetail, "refusal_detail"),
    ];
    let refusal_cases = [
        (
            LifecycleRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
        ),
        (
            LifecycleRefusalKind::UnselectedIdentifier,
            "unselected_identifier",
        ),
        (LifecycleRefusalKind::ReplayedFailure, "replayed_failure"),
        (
            LifecycleRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            LifecycleRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            LifecycleRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];
    let recovery_cases = [
        (
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm,
            "supply_accepted_lifecycle_form",
        ),
        (
            LifecycleRecoveryAction::SelectRegisteredLifecycleMember,
            "select_registered_lifecycle_member",
        ),
        (
            LifecycleRecoveryAction::AwaitOrReconcileLiveLease,
            "await_or_reconcile_live_lease",
        ),
        (
            LifecycleRecoveryAction::IssueFreshIdempotencyKey,
            "issue_fresh_idempotency_key",
        ),
        (
            LifecycleRecoveryAction::InspectObservedServiceSettlement,
            "inspect_observed_service_settlement",
        ),
        (
            LifecycleRecoveryAction::RetryPreEffectLifecycleCall,
            "retry_pre_effect_lifecycle_call",
        ),
    ];

    // Act & Assert
    assert_eq!(domain_cases.len(), LifecycleErrorDomain::ALL.len());
    for (variant, expected) in domain_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(LifecycleErrorDomain::try_from_name(expected), Ok(variant));
        assert_eq!(LifecycleErrorDomain::try_from(expected), Ok(variant));
    }

    assert_eq!(disposition_cases.len(), LifecycleDisposition::ALL.len());
    for (variant, expected) in disposition_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(LifecycleDisposition::try_from_name(expected), Ok(variant));
        assert_eq!(LifecycleDisposition::try_from(expected), Ok(variant));
    }

    assert_eq!(pre_cases.len(), LifecyclePreCustodyDisposition::ALL.len());
    for (variant, expected) in pre_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(
            LifecyclePreCustodyDisposition::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(
            LifecyclePreCustodyDisposition::try_from(expected),
            Ok(variant)
        );
    }

    assert_eq!(post_cases.len(), LifecyclePostCustodyDisposition::ALL.len());
    for (variant, expected) in post_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(
            LifecyclePostCustodyDisposition::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(
            LifecyclePostCustodyDisposition::try_from(expected),
            Ok(variant)
        );
    }

    assert_eq!(slot_cases.len(), LifecycleReceiptSlot::ALL.len());
    for (variant, expected) in slot_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(LifecycleReceiptSlot::try_from_name(expected), Ok(variant));
        assert_eq!(LifecycleReceiptSlot::try_from(expected), Ok(variant));
    }

    assert_eq!(cause_cases.len(), LifecycleCauseKind::ALL.len());
    for (variant, expected) in cause_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(LifecycleCauseKind::try_from_name(expected), Ok(variant));
        assert_eq!(LifecycleCauseKind::try_from(expected), Ok(variant));
    }

    assert_eq!(refusal_cases.len(), LifecycleRefusalKind::ALL.len());
    for (variant, expected) in refusal_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(LifecycleRefusalKind::try_from_name(expected), Ok(variant));
        assert_eq!(LifecycleRefusalKind::try_from(expected), Ok(variant));
    }

    assert_eq!(recovery_cases.len(), LifecycleRecoveryAction::ALL.len());
    for (variant, expected) in recovery_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(
            LifecycleRecoveryAction::try_from_name(expected),
            Ok(variant)
        );
        assert_eq!(LifecycleRecoveryAction::try_from(expected), Ok(variant));
    }
} // unit_identifiers_spellings_display_and_known_name_admission_round_trip

/// Covers: SI-06, IC-03, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unknown boundary spellings fail closed with UnknownIdentifierName naming the owning domain, secret-free Display, and None Error::source.
/// Arrange: an unrecognized spelling "unknown_token" across all eight identifier domains.
/// Act: invoke try_from_name("unknown_token") on each identifier type and inspect Display and Error::source.
/// Assert: each returns the exact expected LifecycleErrorIdentifierError, Display contains domain.name() and unrecognized_name, and Error::source returns None.
#[test]
fn unit_identifiers_refuse_unknown_name_with_typed_domain_and_display() {
    // Arrange
    let bad_name = "unknown_token";
    let expected_error =
        |domain: LifecycleErrorDomain| LifecycleErrorIdentifierError::UnknownIdentifierName {
            domain,
            unrecognized_name: bad_name.to_owned(),
        };

    // Act
    let results: [(
        LifecycleErrorDomain,
        Result<(), LifecycleErrorIdentifierError>,
    ); 8] = [
        (
            LifecycleErrorDomain::Domain,
            LifecycleErrorDomain::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::Disposition,
            LifecycleDisposition::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::PreCustodyDisposition,
            LifecyclePreCustodyDisposition::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::PostCustodyDisposition,
            LifecyclePostCustodyDisposition::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::ReceiptSlot,
            LifecycleReceiptSlot::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::CauseKind,
            LifecycleCauseKind::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::RefusalKind,
            LifecycleRefusalKind::try_from_name(bad_name).map(|_| ()),
        ),
        (
            LifecycleErrorDomain::RecoveryAction,
            LifecycleRecoveryAction::try_from_name(bad_name).map(|_| ()),
        ),
    ];

    // Assert
    for (domain, outcome) in results {
        let expected = expected_error(domain);
        assert_eq!(outcome, Err(expected.clone()));
        let rendered = expected.to_string();
        assert!(rendered.contains(domain.name()));
        assert!(rendered.contains(bad_name));
        assert!(expected.source().is_none());
    }
} // unit_identifiers_refuse_unknown_name_with_typed_domain_and_display
