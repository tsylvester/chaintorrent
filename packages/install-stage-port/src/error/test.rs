//! Unit tests proving closed-set `ALL` ordering, canonical spellings, single-use recovery gating, safe recovery actions, and refusal-detail formatting for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
};

use crate::declaration::{InstallStageIdentifier, InstallStageInputSlot};

use super::interface::{
    InstallStageDisposition, InstallStageRecoveryAction, InstallStageRefusalDetail,
};

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_distinct_snake_case(names: &[&'static str]) {
    let mut seen = BTreeSet::new();
    for &spelling in names {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "spelling must be lowercase snake_case: {spelling}"
        );
        assert!(seen.insert(spelling), "duplicate spelling: {spelling}");
    }
}

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: `InstallStageDisposition::ALL` and `InstallStageRecoveryAction::ALL` are strictly ascending under derived `Ord` and match `BTreeSet` iteration order.
/// Arrange: the `ALL` arrays of `InstallStageDisposition` and `InstallStageRecoveryAction`.
/// Act: inspect adjacent `Ord` pairs and `BTreeSet` iteration order for both closed enums.
/// Assert: both `ALL` arrays are non-empty, strictly ascending under `Ord`, and identical to `BTreeSet` iteration order.
#[test]
fn closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order() {
    // Arrange
    let dispositions = &InstallStageDisposition::ALL;
    let recovery_actions = &InstallStageRecoveryAction::ALL;

    // Act
    let disposition_count = dispositions.len();
    let recovery_action_count = recovery_actions.len();

    // Assert
    assert_eq!(disposition_count, 4);
    assert_eq!(recovery_action_count, 5);
    assert_strictly_ascending_all(dispositions);
    assert_strictly_ascending_all(recovery_actions);
} // closed_set_all_arrays_are_strictly_ascending_and_match_btree_set_order

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, XA-04, BRANCH-DISPOSITION-NAME
/// Contract: every `InstallStageDisposition` variant maps to its distinct canonical lowercase snake-case `&'static str` spelling.
/// Arrange: all four variants in `InstallStageDisposition::ALL`.
/// Act: invoke `InstallStageDisposition::name` on each variant.
/// Assert: the four spellings equal the exact specification names and are distinct lowercase snake-case.
#[test]
fn disposition_names_are_distinct_canonical_snake_case() {
    // Arrange
    let all = InstallStageDisposition::ALL;

    // Act
    let names: Vec<&'static str> = all.into_iter().map(InstallStageDisposition::name).collect();

    // Assert
    assert_eq!(
        names,
        vec![
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    );
    assert_distinct_snake_case(&names);
} // disposition_names_are_distinct_canonical_snake_case

/// Covers: SI-11, IC-04, XA-04, BRANCH-DISPOSITION-PERMITS-RECOVERY
/// Contract: `InstallStageDisposition::permits_single_use_recovery` returns `true` for `ValueRefusal` and `PreEffectFailure`.
/// Arrange: `InstallStageDisposition::ValueRefusal` and `InstallStageDisposition::PreEffectFailure`.
/// Act: invoke `permits_single_use_recovery` on both variants.
/// Assert: both return `true`.
#[test]
fn disposition_permits_single_use_recovery_for_value_refusal_and_pre_effect() {
    // Arrange
    let value_refusal = InstallStageDisposition::ValueRefusal;
    let pre_effect = InstallStageDisposition::PreEffectFailure;

    // Act
    let permits_value_refusal = value_refusal.permits_single_use_recovery();
    let permits_pre_effect = pre_effect.permits_single_use_recovery();

    // Assert
    assert!(permits_value_refusal);
    assert!(permits_pre_effect);
} // disposition_permits_single_use_recovery_for_value_refusal_and_pre_effect

/// Covers: SI-14, SI-15, IC-07, XA-04, BRANCH-DISPOSITION-FORBIDS-RECOVERY
/// Contract: `InstallStageDisposition::permits_single_use_recovery` returns `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
/// Arrange: `InstallStageDisposition::SettledPostEffectFailure` and `InstallStageDisposition::AmbiguousInFlightFailure`.
/// Act: invoke `permits_single_use_recovery` on both variants.
/// Assert: both return `false`.
#[test]
fn disposition_forbids_single_use_recovery_for_settled_and_ambiguous() {
    // Arrange
    let settled = InstallStageDisposition::SettledPostEffectFailure;
    let ambiguous = InstallStageDisposition::AmbiguousInFlightFailure;

    // Act
    let permits_settled = settled.permits_single_use_recovery();
    let permits_ambiguous = ambiguous.permits_single_use_recovery();

    // Assert
    assert!(!permits_settled);
    assert!(!permits_ambiguous);
} // disposition_forbids_single_use_recovery_for_settled_and_ambiguous

/// Covers: XA-04, BRANCH-RECOVERY-ACTION-NAME
/// Contract: every `InstallStageRecoveryAction` variant maps to its distinct canonical lowercase snake-case `&'static str` spelling with zero insecure bypass terms.
/// Arrange: all five variants in `InstallStageRecoveryAction::ALL`.
/// Act: invoke `InstallStageRecoveryAction::name` on each variant.
/// Assert: the five spellings equal the exact specification names, are distinct lowercase snake-case, and contain no insecure bypass tokens.
#[test]
fn recovery_action_names_are_distinct_canonical_snake_case_without_bypass_terms() {
    // Arrange
    let all = InstallStageRecoveryAction::ALL;

    // Act
    let names: Vec<&'static str> = all
        .into_iter()
        .map(InstallStageRecoveryAction::name)
        .collect();

    // Assert
    assert_eq!(
        names,
        vec![
            "correct_plan_or_inputs",
            "retry_with_recovered_inputs",
            "wait_or_reconcile_active_lease",
            "inspect_settled_outcome_or_compensate",
            "inspect_prior_claimed_output",
        ]
    );
    assert_distinct_snake_case(&names);
    for name in &names {
        assert!(!name.contains("bypass"));
        assert!(!name.contains("skip"));
        assert!(!name.contains("disable"));
    }
} // recovery_action_names_are_distinct_canonical_snake_case_without_bypass_terms

/// Covers: SI-10, SI-14, SI-15, IC-01, IC-05, IC-07, XA-04, BRANCH-REFUSAL-DETAIL-NAME
/// Contract: every `InstallStageRefusalDetail` variant maps to its distinct canonical lowercase snake-case `&'static str` spelling.
/// Arrange: one instance of each of the six `InstallStageRefusalDetail` variants.
/// Act: invoke `InstallStageRefusalDetail::name` on each instance.
/// Assert: the six spellings match the exact specification names and are distinct lowercase snake-case.
#[test]
fn refusal_detail_names_are_distinct_canonical_snake_case() {
    // Arrange
    let details = [
        InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::CompositionPlan,
        },
        InstallStageRefusalDetail::UnselectedIdentifier {
            identifier: InstallStageIdentifier::Coordinator,
        },
        InstallStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        InstallStageRefusalDetail::LiveLeaseConflict,
        InstallStageRefusalDetail::KeyPayloadMismatch,
        InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let names: Vec<&'static str> = details
        .iter()
        .map(InstallStageRefusalDetail::name)
        .collect();

    // Assert
    assert_eq!(
        names,
        vec![
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ]
    );
    assert_distinct_snake_case(&names);
} // refusal_detail_names_are_distinct_canonical_snake_case

/// Covers: SI-10, SI-14, SI-15, IC-01, IC-05, IC-07, XA-04, BRANCH-REFUSAL-DETAIL-DISPLAY
/// Contract: `InstallStageRefusalDetail::fmt` renders each variant's canonical name alongside typed non-secret context (`expected_slot.name()`, `identifier.name()`, or `outcome.observation().fact_kind().name()` and `outcome.fencing_token()`) without suggesting insecure bypasses.
/// Arrange: all six `InstallStageRefusalDetail` variants including a `ReplayedFailure` carrying `CounterpartyStateOccupied` and fencing token `7`.
/// Act: format each variant through `std::fmt::Display`.
/// Assert: every formatted string includes the variant's canonical name and exact typed non-secret context while omitting insecure bypass terms.
#[test]
fn refusal_detail_display_renders_typed_non_secret_context_for_every_variant() {
    // Arrange
    let token: FencingToken = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(7_u64),
    });
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            ..Default::default()
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(token),
            observation: Some(observation),
            ..Default::default()
        });
    let receipt = InstallStageRefusalDetail::ReceiptFormRefusal {
        expected_slot: InstallStageInputSlot::StoreRootLayout,
    };
    let unselected = InstallStageRefusalDetail::UnselectedIdentifier {
        identifier: InstallStageIdentifier::Coordinator,
    };
    let replayed = InstallStageRefusalDetail::ReplayedFailure { outcome };
    let live_lease = InstallStageRefusalDetail::LiveLeaseConflict;
    let key_mismatch = InstallStageRefusalDetail::KeyPayloadMismatch;
    let already_claimed = InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput;

    // Act
    let rendered = [
        receipt.to_string(),
        unselected.to_string(),
        replayed.to_string(),
        live_lease.to_string(),
        key_mismatch.to_string(),
        already_claimed.to_string(),
    ];

    // Assert
    assert!(rendered[0].contains("receipt_form_refusal"));
    assert!(rendered[0].contains("store_root_layout"));
    assert!(rendered[1].contains("unselected_identifier"));
    assert!(rendered[1].contains("coordinator"));
    assert!(rendered[2].contains("replayed_failure"));
    assert!(rendered[2].contains("counterparty_state_occupied"));
    assert!(rendered[2].contains(&token.to_string()));
    assert_eq!(rendered[3], "live_lease_conflict");
    assert_eq!(rendered[4], "key_payload_mismatch");
    assert_eq!(rendered[5], "already_claimed_single_use_output");
    for summary in &rendered {
        let lower = summary.to_ascii_lowercase();
        assert!(!lower.contains("bypass"));
        assert!(!lower.contains("skip"));
        assert!(!lower.contains("disable"));
    }
} // refusal_detail_display_renders_typed_non_secret_context_for_every_variant
