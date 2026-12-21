//! Unit tests for closed-set ordering, identifier spellings, boundary admission, disposition narrowing/widening, receipt slot mapping, refusal details, and error causes.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};

use crate::declaration::{FirewallDeclarationError, FirewallIdentifier, FirewallInputSlot};

use super::interface::{
    FirewallCauseKind, FirewallDisposition, FirewallDispositionNarrowing, FirewallErrorCause,
    FirewallErrorConstructionError, FirewallErrorDomain, FirewallPostCustodyDisposition,
    FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail, FirewallReceiptSlot,
    FirewallRecoveryAction, FirewallRefusalDetail, FirewallRefusalDetailNarrowing,
    FirewallRefusalKind,
};
use super::mock::{
    SampleFirewallMemberError, SampleFirewallMemberErrorOverrides,
    build_boxed_firewall_member_error, build_sample_firewall_member_error,
};

const UNKNOWN_ERROR_TOKEN: &str = "__unknown_firewall_error_token__";

fn check_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(
    label: &'static str,
    items: &[T],
) -> Vec<String> {
    let mut failures = Vec::new();
    let sorted: Vec<T> = items
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    if sorted.as_slice() != items {
        failures.push(format!(
            "{label}: BTreeSet order disagreed with declared slice order"
        ));
    }
    for pair in items.windows(2) {
        if pair[0] >= pair[1] {
            failures.push(format!("{label}: {:?} >= {:?}", pair[0], pair[1]));
        }
    }
    failures
}

fn check_unit_identifier<T>(
    all: &[T],
    expected_names: &[&'static str],
    domain: FirewallErrorDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, FirewallErrorConstructionError>,
) -> Vec<String>
where
    T: Copy + Ord + std::fmt::Debug + TryFrom<&'static str, Error = FirewallErrorConstructionError>,
{
    let mut failures = check_strictly_ascending(domain.name(), all);
    let actual_names: Vec<&str> = all.iter().copied().map(name_fn).collect();
    if actual_names.as_slice() != expected_names {
        failures.push(format!(
            "{}: names {:?} != {:?}",
            domain.name(),
            actual_names,
            expected_names
        ));
    }
    for (&variant, &spelling) in all.iter().zip(expected_names.iter()) {
        if try_from_name_fn(spelling) != Ok(variant) || T::try_from(spelling) != Ok(variant) {
            failures.push(format!(
                "{}: admission failed for {spelling:?}",
                domain.name()
            ));
        }
    }
    let expected_err = Err(FirewallErrorConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: UNKNOWN_ERROR_TOKEN.to_owned(),
    });
    if try_from_name_fn(UNKNOWN_ERROR_TOKEN) != expected_err
        || T::try_from(UNKNOWN_ERROR_TOKEN) != expected_err
    {
        failures.push(format!("{}: unknown name refusal mismatch", domain.name()));
    }
    failures
}

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every unit closed-set identifier declares ALL in strictly ascending Ord order, maps each variant to its canonical snake-case spelling, round-trips known names via try_from_name and TryFrom<&str>, and refuses unknown names with its typed FirewallErrorDomain; parameterized FirewallDispositionNarrowing and FirewallPreEffectRefusalDetail preserve declared Ord and BTreeSet ordering.
/// Arrange: all eight unit closed-set ALL slices, their canonical spelling tables, and ordered sample arrays across FirewallDispositionNarrowing and FirewallPreEffectRefusalDetail.
/// Act: evaluate Ord/BTreeSet ordering, name() outputs, try_from_name/TryFrom<&str> round-trips, and unknown-name refusals across all eight unit domains plus parameterized closed-set ordering.
/// Assert: zero domain or parameterized ordering failures are collected across all checked closed sets.
#[test]
fn all_unit_and_parameterized_closed_sets_obey_order_spelling_and_admission_contracts() {
    // Arrange
    let narrowing_samples = [
        FirewallDispositionNarrowing::PreEffect(FirewallPreEffectDisposition::ValueRefusal),
        FirewallDispositionNarrowing::PreEffect(FirewallPreEffectDisposition::PreEffectFailure),
        FirewallDispositionNarrowing::PostCustody(
            FirewallPostCustodyDisposition::SettledPostEffectFailure,
        ),
        FirewallDispositionNarrowing::PostCustody(
            FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let refusal_samples = [
        FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: FirewallReceiptSlot::RuleSpec,
        },
        FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: FirewallReceiptSlot::InvocationEnvelope,
        },
        FirewallPreEffectRefusalDetail::UnselectedIdentifier {
            identifier: FirewallIdentifier::Windows,
        },
        FirewallPreEffectRefusalDetail::UnselectedIdentifier {
            identifier: FirewallIdentifier::Linux,
        },
        FirewallPreEffectRefusalDetail::LiveLeaseConflict,
        FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
        FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    macro_rules! check_unit {
        ($ty:ty, $domain:ident, $names:expr) => {
            check_unit_identifier(
                &<$ty>::ALL,
                $names,
                FirewallErrorDomain::$domain,
                <$ty>::name,
                <$ty>::try_from_name,
            )
        };
    }

    // Act
    let mut failures = Vec::new();
    failures.extend(check_unit!(
        FirewallErrorDomain,
        Domain,
        &[
            "domain",
            "disposition",
            "pre_effect_disposition",
            "post_custody_disposition",
            "cause_kind",
            "refusal_kind",
            "receipt_slot",
            "recovery_action",
        ]
    ));
    failures.extend(check_unit!(
        FirewallDisposition,
        Disposition,
        &[
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    ));
    failures.extend(check_unit!(
        FirewallPreEffectDisposition,
        PreEffectDisposition,
        &["value_refusal", "pre_effect_failure"]
    ));
    failures.extend(check_unit!(
        FirewallPostCustodyDisposition,
        PostCustodyDisposition,
        &["settled_post_effect_failure", "ambiguous_in_flight_failure"]
    ));
    failures.extend(check_unit!(
        FirewallCauseKind,
        CauseKind,
        &["member_source", "refusal_detail"]
    ));
    failures.extend(check_unit!(
        FirewallRefusalKind,
        RefusalKind,
        &[
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ]
    ));
    failures.extend(check_unit!(
        FirewallReceiptSlot,
        ReceiptSlot,
        &[
            "rule_spec",
            "presence_authorization",
            "cross_slot_relation",
            "stage_plan_parameters",
            "invocation_envelope",
        ]
    ));
    failures.extend(check_unit!(
        FirewallRecoveryAction,
        RecoveryAction,
        &[
            "reverify_consented_rule_input",
            "check_configured_adapter_selection",
            "retry_pre_effect_with_recovered_inputs",
            "await_active_lease_or_reconcile",
            "inspect_settled_outcome_or_compensate",
        ]
    ));
    failures.extend(check_strictly_ascending(
        "FirewallDispositionNarrowing",
        &narrowing_samples,
    ));
    failures.extend(check_strictly_ascending(
        "FirewallPreEffectRefusalDetail",
        &refusal_samples,
    ));

    // Assert
    assert_eq!(failures, Vec::<String>::new());
} // all_unit_and_parameterized_closed_sets_obey_order_spelling_and_admission_contracts

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-DISPOSITION-PRE-EFFECT-NARROW-AND-WIDEN, BRANCH-DISPOSITION-POST-CUSTODY-NARROW-AND-WIDEN
/// Contract: FirewallDisposition classifies pre-effect dispositions as admitting single-use recovery and post-custody dispositions as forbidding it, narrowing and widening losslessly while preserving canonical spellings.
/// Arrange: all four FirewallDisposition variants paired with their expected recovery flags and narrowed subsets.
/// Act: invoke admits_single_use_recovery, into_narrowing, and into_disposition across every FirewallDisposition variant.
/// Assert: every variant matches its expected recovery flag, narrowed sum arm, widened disposition, and spelling identity.
#[test]
fn disposition_narrowing_and_widening_partition_pre_effect_and_post_custody_states() {
    // Arrange
    let pre_effect_cases = [
        (
            FirewallDisposition::ValueRefusal,
            FirewallPreEffectDisposition::ValueRefusal,
        ),
        (
            FirewallDisposition::PreEffectFailure,
            FirewallPreEffectDisposition::PreEffectFailure,
        ),
    ];
    let post_custody_cases = [
        (
            FirewallDisposition::SettledPostEffectFailure,
            FirewallPostCustodyDisposition::SettledPostEffectFailure,
        ),
        (
            FirewallDisposition::AmbiguousInFlightFailure,
            FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act & Assert
    for (disposition, expected_pre) in pre_effect_cases {
        // Act
        let admits = disposition.admits_single_use_recovery();
        let narrowed = disposition.into_narrowing();
        let widened = expected_pre.into_disposition();

        // Assert
        assert!(admits);
        assert_eq!(
            narrowed,
            FirewallDispositionNarrowing::PreEffect(expected_pre)
        );
        assert_eq!(widened, disposition);
        assert_eq!(expected_pre.name(), disposition.name());
    }
    for (disposition, expected_post) in post_custody_cases {
        // Act
        let admits = disposition.admits_single_use_recovery();
        let narrowed = disposition.into_narrowing();
        let widened = expected_post.into_disposition();

        // Assert
        assert!(!admits);
        assert_eq!(
            narrowed,
            FirewallDispositionNarrowing::PostCustody(expected_post)
        );
        assert_eq!(widened, disposition);
        assert_eq!(expected_post.name(), disposition.name());
    }
} // disposition_narrowing_and_widening_partition_pre_effect_and_post_custody_states

/// Covers: SI-19, ST-06, BRANCH-RECEIPT-SLOT-FROM-INPUT-SLOT
/// Contract: FirewallReceiptSlot::from_input_slot maps FirewallInputSlot::RuleSpec and PresenceAuthorization onto their matching FirewallReceiptSlot variants preserving spelling parity.
/// Arrange: FirewallInputSlot::RuleSpec and FirewallInputSlot::PresenceAuthorization.
/// Act: map each input slot through FirewallReceiptSlot::from_input_slot.
/// Assert: each mapped FirewallReceiptSlot matches the expected variant and shares identical canonical spelling with its input slot.
#[test]
fn receipt_slot_from_input_slot_preserves_variant_and_spelling_parity() {
    // Arrange
    let cases = [
        (FirewallInputSlot::RuleSpec, FirewallReceiptSlot::RuleSpec),
        (
            FirewallInputSlot::PresenceAuthorization,
            FirewallReceiptSlot::PresenceAuthorization,
        ),
    ];

    for (input_slot, expected_receipt_slot) in cases {
        // Act
        let mapped = FirewallReceiptSlot::from_input_slot(input_slot);

        // Assert
        assert_eq!(mapped, expected_receipt_slot);
        assert_eq!(mapped.name(), input_slot.name());
    }
} // receipt_slot_from_input_slot_preserves_variant_and_spelling_parity

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-REFUSAL-DETAIL-KIND-AND-NARROW-PRE-EFFECT, BRANCH-REFUSAL-DETAIL-KIND-AND-NARROW-REPLAYED
/// Contract: FirewallPreEffectRefusalDetail and FirewallRefusalDetail project matching FirewallRefusalKind values, widen losslessly, and narrow into PreEffect vs ReplayedFailure arms.
/// Arrange: all five FirewallPreEffectRefusalDetail variants plus one ReplayedFailure carrying a built ObservedSettlementOutcome.
/// Act: evaluate kind(), into_refusal_detail(), and into_narrowing() across all six refusal variants.
/// Assert: every pre-effect refusal round-trips through widening and narrowing with matching kind, and ReplayedFailure narrows to ReplayedFailure(outcome) with kind ReplayedFailure.
#[test]
fn refusal_detail_kind_widening_and_narrowing_preserve_non_replay_and_replayed_arms() {
    // Arrange
    let pre_effect_cases = [
        (
            FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::CrossSlotRelation,
            },
            FirewallRefusalKind::ReceiptFormRefusal,
        ),
        (
            FirewallPreEffectRefusalDetail::UnselectedIdentifier {
                identifier: FirewallIdentifier::Macos,
            },
            FirewallRefusalKind::UnselectedIdentifier,
        ),
        (
            FirewallPreEffectRefusalDetail::LiveLeaseConflict,
            FirewallRefusalKind::LiveLeaseConflict,
        ),
        (
            FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
            FirewallRefusalKind::KeyPayloadMismatch,
        ),
        (
            FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput,
            FirewallRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let replayed_detail = FirewallRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    for (pre_detail, expected_kind) in pre_effect_cases {
        // Act
        let pre_kind = pre_detail.kind();
        let widened = pre_detail.into_refusal_detail();
        let widened_kind = widened.kind();
        let narrowed = widened.into_narrowing();

        // Assert
        assert_eq!(pre_kind, expected_kind);
        assert_eq!(widened_kind, expected_kind);
        assert_eq!(
            narrowed,
            FirewallRefusalDetailNarrowing::PreEffect(pre_detail)
        );
    }

    // Act
    let replayed_kind = replayed_detail.kind();
    let replayed_narrowed = replayed_detail.into_narrowing();

    // Assert
    assert_eq!(replayed_kind, FirewallRefusalKind::ReplayedFailure);
    assert_eq!(
        replayed_narrowed,
        FirewallRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // refusal_detail_kind_widening_and_narrowing_preserve_non_replay_and_replayed_arms

/// Covers: SI-19, XA-04@v2, BRANCH-CAUSE-MEMBER-SOURCE-INSPECT-AND-DOWNCAST, BRANCH-CAUSE-REFUSAL-DETAIL-INSPECT, BRANCH-CAUSE-OUTER-EQUALITY
/// Contract: FirewallErrorCause reports MemberSource vs RefusalDetail kinds, supports typed member-source downcasting, and implements outer equality ignoring opaque member-source payload identity while comparing RefusalDetail structurally.
/// Arrange: two MemberSource causes carrying distinct SampleFirewallMemberError payloads and two RefusalDetail causes (one ReceiptFormRefusal and one KeyPayloadMismatch).
/// Act: inspect kind, refusal_detail, member_source, downcast_member_source (matching and mismatched types), and PartialEq across same and mixed cause arms.
/// Assert: MemberSource downcasts cleanly to SampleFirewallMemberError and returns None for FirewallDeclarationError, RefusalDetail returns None for member source queries, and outer equality treats both MemberSource causes as equal while distinguishing differing RefusalDetail and mixed arms.
#[test]
fn error_cause_inspection_downcasting_and_outer_equality_match_contract() {
    // Arrange
    let first_member = build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
        reason_code: Some(403),
        detail_label: Some("prompt_denied".to_owned()),
    });
    let first_cause = FirewallErrorCause::MemberSource(build_boxed_firewall_member_error(
        SampleFirewallMemberErrorOverrides {
            reason_code: Some(403),
            detail_label: Some("prompt_denied".to_owned()),
        },
    ));
    let second_cause = FirewallErrorCause::MemberSource(build_boxed_firewall_member_error(
        SampleFirewallMemberErrorOverrides {
            reason_code: Some(500),
            detail_label: Some("backend_timeout".to_owned()),
        },
    ));
    let receipt_detail = FirewallRefusalDetail::ReceiptFormRefusal {
        slot: FirewallReceiptSlot::StagePlanParameters,
    };
    let receipt_cause = FirewallErrorCause::RefusalDetail(receipt_detail.clone());
    let receipt_cause_same = FirewallErrorCause::RefusalDetail(receipt_detail.clone());
    let mismatch_cause =
        FirewallErrorCause::RefusalDetail(FirewallRefusalDetail::KeyPayloadMismatch);

    // Act
    let member_kind = first_cause.kind();
    let member_refusal = first_cause.refusal_detail();
    let member_borrow_present = first_cause.member_source().is_some();
    let member_downcast_match = first_cause.downcast_member_source::<SampleFirewallMemberError>();
    let member_downcast_wrong = first_cause.downcast_member_source::<FirewallDeclarationError>();

    let refusal_kind = receipt_cause.kind();
    let refusal_borrow = receipt_cause.refusal_detail();
    let refusal_source = receipt_cause.member_source();
    let refusal_downcast = receipt_cause.downcast_member_source::<SampleFirewallMemberError>();

    // Assert
    assert_eq!(member_kind, FirewallCauseKind::MemberSource);
    assert_eq!(member_refusal, None);
    assert!(member_borrow_present);
    assert_eq!(member_downcast_match, Some(&first_member));
    assert_eq!(member_downcast_wrong, None);

    assert_eq!(refusal_kind, FirewallCauseKind::RefusalDetail);
    assert_eq!(refusal_borrow, Some(&receipt_detail));
    assert!(refusal_source.is_none());
    assert_eq!(refusal_downcast, None);

    assert_eq!(first_cause, second_cause);
    assert_eq!(receipt_cause, receipt_cause_same);
    assert_ne!(receipt_cause, mismatch_cause);
    assert_ne!(first_cause, receipt_cause);
    assert_ne!(receipt_cause, first_cause);
} // error_cause_inspection_downcasting_and_outer_equality_match_contract
