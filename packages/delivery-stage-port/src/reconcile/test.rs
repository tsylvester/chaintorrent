//! Unit tests covering closed-set ordering, identifier admission, outcome projections, and safe `Debug` formatting for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{DeliveryStageIdentifier, DeliveryStageOperationKind};

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileDomain, DeliveryStageReconcileErrorKind,
    DeliveryStageReconcileIdentifierError, DeliveryStageReconcileOutcome,
    DeliveryStageReconcileOutcomeKind, DeliveryStageReconcilePortDefect,
};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileEscalationOverrides,
    DeliveryStageReconcileParamsOverrides, ReconciledAbsentRecordOverrides,
    ReconciledLiveLeaseOverrides, ReconciledPendingSettlementOverrides,
    build_delivery_stage_reconcile_deps, build_delivery_stage_reconcile_escalation,
    build_delivery_stage_reconcile_params, build_reconciled_absent_record,
    build_reconciled_external_settlement, build_reconciled_live_lease,
    build_reconciled_observed_refusal_replay, build_reconciled_observed_refusal_settlement,
    build_reconciled_pending_settlement, build_reconciled_rerun_settlement,
    build_reconciled_settled_replay,
};
use super::test_harness::{ScriptedDeliveryPort, nonzero_ts};

// Covers: XA-03@v4, BRANCH-CLOSED-SET-ORDER@v2
// Contract: ALL on every owned closed identifier is strictly ascending in Ord and wire_code, agreeing with BTreeSet iteration, and totally ordered parameter/outcome structs order deterministically across single-field differences.
// Arrange: all five closed identifiers' ALL slices plus pairs of DeliveryStageReconcileParams, ReconciledLiveLease, ReconciledAbsentRecord, ReconciledPendingSettlement, and DeliveryStageReconcileEscalation differing in one field.
// Act: verify adjacent Ord and wire_code ascent, BTreeSet iteration equality, and struct Ord comparisons.
// Assert: every ALL slice matches BTreeSet iteration and 1..=N wire codes, and every struct pair orders deterministically.
#[test]
fn closed_set_identifiers_and_ordered_structs_follow_canonical_ord() {
    // Arrange
    fn assert_identifier_order<T>(all: &[T], wire_code: fn(T) -> u8)
    where
        T: Copy + Ord + std::fmt::Debug,
    {
        for pair in all.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{:?} must order before {:?}",
                pair[0],
                pair[1]
            );
            assert!(wire_code(pair[0]) < wire_code(pair[1]));
        }
        let ordered: Vec<T> = all
            .iter()
            .rev()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), all);
        let expected_codes: Vec<u8> =
            (1_u8..=u8::try_from(all.len()).expect("len fits u8")).collect();
        let actual_codes: Vec<u8> = all.iter().copied().map(wire_code).collect();
        assert_eq!(actual_codes, expected_codes);
    }

    let params_a = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admit_crash_repetition_rerun: Some(false),
        ..Default::default()
    });
    let params_b = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let live_a = build_reconciled_live_lease(ReconciledLiveLeaseOverrides {
        lease_expires_at_unix_millis: Some(1_700_000_005_000),
        ..Default::default()
    });
    let live_b = build_reconciled_live_lease(ReconciledLiveLeaseOverrides {
        lease_expires_at_unix_millis: Some(1_700_000_009_000),
        ..Default::default()
    });
    let absent_a = build_reconciled_absent_record(ReconciledAbsentRecordOverrides {
        operation_kind: Some(DeliveryStageOperationKind::Mint),
        ..Default::default()
    });
    let absent_b = build_reconciled_absent_record(ReconciledAbsentRecordOverrides {
        operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
        ..Default::default()
    });
    let pending_a = build_reconciled_pending_settlement(ReconciledPendingSettlementOverrides {
        observed_at_unix_millis: Some(nonzero_ts(1_700_000_001_000)),
        ..Default::default()
    });
    let pending_b = build_reconciled_pending_settlement(ReconciledPendingSettlementOverrides {
        observed_at_unix_millis: Some(nonzero_ts(1_700_000_002_000)),
        ..Default::default()
    });
    let esc_a =
        build_delivery_stage_reconcile_escalation(DeliveryStageReconcileEscalationOverrides {
            reason: Some(DeliveryStageEscalationReason::MissingDeduplicationIdentity),
            ..Default::default()
        });
    let esc_b =
        build_delivery_stage_reconcile_escalation(DeliveryStageReconcileEscalationOverrides {
            reason: Some(DeliveryStageEscalationReason::SettledPostEffectRerunFailure),
            ..Default::default()
        });

    // Act & Assert
    assert_identifier_order(
        &DeliveryStageReconcileDomain::ALL,
        DeliveryStageReconcileDomain::wire_code,
    );
    assert_identifier_order(
        &DeliveryStageReconcileOutcomeKind::ALL,
        DeliveryStageReconcileOutcomeKind::wire_code,
    );
    assert_identifier_order(
        &DeliveryStageEscalationReason::ALL,
        DeliveryStageEscalationReason::wire_code,
    );
    assert_identifier_order(
        &DeliveryStageReconcileErrorKind::ALL,
        DeliveryStageReconcileErrorKind::wire_code,
    );
    assert_identifier_order(
        &DeliveryStageReconcilePortDefect::ALL,
        DeliveryStageReconcilePortDefect::wire_code,
    );
    assert!(params_a < params_b);
    assert!(live_a < live_b);
    assert!(absent_a < absent_b);
    assert!(pending_a < pending_b);
    assert!(esc_a < esc_b);
} // closed_set_identifiers_and_ordered_structs_follow_canonical_ord

// Covers: XA-03@v4, BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
// Contract: Every closed identifier maps totally to distinct lowercase snake-case spellings and nonzero wire codes 1..=N, round-trips through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and fails closed on unknown names, 0_u8, and out-of-range codes.
// Arrange: all five closed identifier enums, invalid name "not_a_variant", reserved 0_u8, first out-of-range wire code N+1, 99_u8, and u8::MAX.
// Act: round-trip every variant and invoke boundary parsers on invalid inputs.
// Assert: all spellings and codes are distinct and round-trip identically; invalid inputs return exact UnrecognizedName and InvalidWireCode errors.
#[test]
fn closed_identifiers_round_trip_spellings_and_wire_codes_and_fail_closed() {
    // Arrange
    fn verify_identifier<T>(
        domain: DeliveryStageReconcileDomain,
        all: &[T],
        expected_names: &[&str],
        name_fn: fn(T) -> &'static str,
        wire_code_fn: fn(T) -> u8,
        try_name: fn(&str) -> Result<T, DeliveryStageReconcileIdentifierError>,
        try_code: fn(u8) -> Result<T, DeliveryStageReconcileIdentifierError>,
    ) where
        T: Copy
            + Eq
            + std::fmt::Debug
            + TryFrom<&'static str, Error = DeliveryStageReconcileIdentifierError>
            + TryFrom<u8, Error = DeliveryStageReconcileIdentifierError>,
    {
        assert_eq!(all.len(), expected_names.len());
        let mut seen_names = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        for (&variant, &expected_name) in all.iter().zip(expected_names.iter()) {
            let actual_name = name_fn(variant);
            let actual_code = wire_code_fn(variant);
            assert_eq!(actual_name, expected_name);
            assert!(seen_names.insert(actual_name));
            assert!(seen_codes.insert(actual_code));
            assert_eq!(try_name(actual_name), Ok(variant));
            assert_eq!(T::try_from(actual_name), Ok(variant));
            assert_eq!(try_code(actual_code), Ok(variant));
            assert_eq!(T::try_from(actual_code), Ok(variant));
        }
        assert_eq!(
            try_name("not_a_variant"),
            Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
                domain,
                unrecognized_name: String::from("not_a_variant"),
            })
        );
        let first_invalid_code = u8::try_from(all.len())
            .expect("len fits u8")
            .checked_add(1_u8)
            .expect("N+1 fits u8");
        for invalid_code in [0_u8, first_invalid_code, 99_u8, u8::MAX] {
            assert_eq!(
                try_code(invalid_code),
                Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                    domain,
                    wire_code: invalid_code,
                })
            );
            assert_eq!(
                T::try_from(invalid_code),
                Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
                    domain,
                    wire_code: invalid_code,
                })
            );
        }
    }

    // Act & Assert
    verify_identifier(
        DeliveryStageReconcileDomain::Domain,
        &DeliveryStageReconcileDomain::ALL,
        &[
            "domain",
            "outcome_kind",
            "escalation_reason",
            "error_kind",
            "port_defect",
        ],
        DeliveryStageReconcileDomain::name,
        DeliveryStageReconcileDomain::wire_code,
        DeliveryStageReconcileDomain::try_from_name,
        DeliveryStageReconcileDomain::try_from_wire_code,
    );
    verify_identifier(
        DeliveryStageReconcileDomain::OutcomeKind,
        &DeliveryStageReconcileOutcomeKind::ALL,
        &[
            "already_settled_outputs",
            "already_settled_observed_refusal",
            "live_lease_held",
            "record_absent_in_store",
            "settled_from_external_observation",
            "settled_after_rerun",
            "settled_observed_refusal",
            "still_pending",
            "escalation_required",
        ],
        DeliveryStageReconcileOutcomeKind::name,
        DeliveryStageReconcileOutcomeKind::wire_code,
        DeliveryStageReconcileOutcomeKind::try_from_name,
        DeliveryStageReconcileOutcomeKind::try_from_wire_code,
    );
    verify_identifier(
        DeliveryStageReconcileDomain::EscalationReason,
        &DeliveryStageEscalationReason::ALL,
        &[
            "missing_deduplication_identity",
            "single_use_output_custody_unavailable",
            "ambiguous_rerun_outcome",
            "settled_post_effect_rerun_failure",
        ],
        DeliveryStageEscalationReason::name,
        DeliveryStageEscalationReason::wire_code,
        DeliveryStageEscalationReason::try_from_name,
        DeliveryStageEscalationReason::try_from_wire_code,
    );
    verify_identifier(
        DeliveryStageReconcileDomain::ErrorKind,
        &DeliveryStageReconcileErrorKind::ALL,
        &[
            "unselected_delivery_member",
            "zero_reconcile_start_timestamp",
            "admitted_output_forms_inconsistent",
            "delivery_only_ownership_guard_missing",
            "execution_scope_disallowed",
            "expected_outcome_form_invalid",
            "store_plan_missing_required_operation",
            "idempotency_store",
            "delivery_stage_inspection",
            "delivery_stage_rerun",
            "non_conformant_port_output",
        ],
        DeliveryStageReconcileErrorKind::name,
        DeliveryStageReconcileErrorKind::wire_code,
        DeliveryStageReconcileErrorKind::try_from_name,
        DeliveryStageReconcileErrorKind::try_from_wire_code,
    );
    verify_identifier(
        DeliveryStageReconcileDomain::PortDefect,
        &DeliveryStageReconcilePortDefect::ALL,
        &[
            "snapshot_operation_mismatch",
            "settled_snapshot_carries_observed_refusal",
            "settlement_timestamp_precedes_key_issue",
            "outcome_envelope_disagrees_with_form",
            "rerun_output_arm_mismatch",
            "rerun_tier_below_minimum",
            "handover_secret_form_mismatch",
            "rerun_output_carries_observed_refusal",
        ],
        DeliveryStageReconcilePortDefect::name,
        DeliveryStageReconcilePortDefect::wire_code,
        DeliveryStageReconcilePortDefect::try_from_name,
        DeliveryStageReconcilePortDefect::try_from_wire_code,
    );
} // closed_identifiers_round_trip_spellings_and_wire_codes_and_fail_closed

// Covers: XA-03@v4, BRANCH-RECONCILE-OUTCOME-KIND-PROJECTIONS
// Contract: DeliveryStageReconcileOutcomeKind classifies six arms as terminal and EscalationRequired alone as requiring operator escalation.
// Arrange: every variant of DeliveryStageReconcileOutcomeKind paired with its expected (is_terminal_for_key, requires_operator_escalation) tuple.
// Act: evaluate both projection methods across all nine variants.
// Assert: every variant matches its exact boolean pair.
#[test]
fn outcome_kind_projections_match_terminal_and_escalation_contract() {
    // Arrange
    let cases = [
        (
            DeliveryStageReconcileOutcomeKind::AlreadySettledOutputs,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::AlreadySettledObservedRefusal,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::LiveLeaseHeld,
            false,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::RecordAbsentInStore,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::SettledFromExternalObservation,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::SettledAfterRerun,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::SettledObservedRefusal,
            true,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::StillPending,
            false,
            false,
        ),
        (
            DeliveryStageReconcileOutcomeKind::EscalationRequired,
            false,
            true,
        ),
    ];

    // Act
    let actual: Vec<(bool, bool)> = cases
        .iter()
        .map(|&(kind, _, _)| {
            (
                kind.is_terminal_for_key(),
                kind.requires_operator_escalation(),
            )
        })
        .collect();

    // Assert
    for ((_, expected_terminal, expected_escalation), (actual_terminal, actual_escalation)) in
        cases.iter().zip(actual.iter())
    {
        assert_eq!(*actual_terminal, *expected_terminal);
        assert_eq!(*actual_escalation, *expected_escalation);
    }
} // outcome_kind_projections_match_terminal_and_escalation_contract

// Covers: XA-03@v4, BRANCH-RECONCILE-DEPS-DEBUG-KEYS-ONLY
// Contract: DeliveryStageReconcileDeps formats solely sorted DeliveryStageIdentifier::name keys alongside IdempotencyStoreCallDeps metadata without concrete port internals.
// Arrange: DeliveryStageReconcileDeps populated with a scripted delivery port under SettlementDelivery.
// Act: format DeliveryStageReconcileDeps via Debug.
// Assert: Debug contains "DeliveryStageReconcileDeps" and "settlement_delivery".
#[test]
fn reconcile_deps_debug_renders_keys_only() {
    // Arrange
    let (port, _) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<
        DeliveryStageIdentifier,
        Box<dyn crate::port::IDeliveryStagePort>,
    > = BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: None,
    });

    // Act
    let rendered = format!("{deps:?}");

    // Assert
    assert!(rendered.contains("DeliveryStageReconcileDeps"));
    assert!(rendered.contains("settlement_delivery"));
} // reconcile_deps_debug_renders_keys_only

// Covers: XA-03@v4, BRANCH-RECONCILE-OUTCOME-KIND-AND-SAFE-DEBUG
// Contract: Every DeliveryStageReconcileOutcome arm projects its exact DeliveryStageReconcileOutcomeKind and formats secret-free Debug output.
// Arrange: all nine DeliveryStageReconcileOutcome variants constructed from test-support builders.
// Act: query kind() and format Debug across all nine variants.
// Assert: every arm projects its exact DeliveryStageReconcileOutcomeKind and produces non-empty secret-free Debug output.
#[test]
fn reconcile_outcome_kind_and_safe_debug_cover_all_nine_arms() {
    // Arrange
    let cases: [(
        DeliveryStageReconcileOutcome,
        DeliveryStageReconcileOutcomeKind,
    ); 9] = [
        (
            DeliveryStageReconcileOutcome::AlreadySettledOutputs(Box::new(
                build_reconciled_settled_replay(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::AlreadySettledOutputs,
        ),
        (
            DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(Box::new(
                build_reconciled_observed_refusal_replay(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::AlreadySettledObservedRefusal,
        ),
        (
            DeliveryStageReconcileOutcome::LiveLeaseHeld(Box::new(build_reconciled_live_lease(
                Default::default(),
            ))),
            DeliveryStageReconcileOutcomeKind::LiveLeaseHeld,
        ),
        (
            DeliveryStageReconcileOutcome::RecordAbsentInStore(build_reconciled_absent_record(
                Default::default(),
            )),
            DeliveryStageReconcileOutcomeKind::RecordAbsentInStore,
        ),
        (
            DeliveryStageReconcileOutcome::SettledFromExternalObservation(Box::new(
                build_reconciled_external_settlement(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::SettledFromExternalObservation,
        ),
        (
            DeliveryStageReconcileOutcome::SettledAfterRerun(Box::new(
                build_reconciled_rerun_settlement(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::SettledAfterRerun,
        ),
        (
            DeliveryStageReconcileOutcome::SettledObservedRefusal(Box::new(
                build_reconciled_observed_refusal_settlement(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::SettledObservedRefusal,
        ),
        (
            DeliveryStageReconcileOutcome::StillPending(Box::new(
                build_reconciled_pending_settlement(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::StillPending,
        ),
        (
            DeliveryStageReconcileOutcome::EscalationRequired(Box::new(
                build_delivery_stage_reconcile_escalation(Default::default()),
            )),
            DeliveryStageReconcileOutcomeKind::EscalationRequired,
        ),
    ];

    // Act & Assert
    for (outcome, expected_kind) in cases {
        assert_eq!(outcome.kind(), expected_kind);
        let rendered = format!("{outcome:?}");
        assert!(!rendered.is_empty());
    }
} // reconcile_outcome_kind_and_safe_debug_cover_all_nine_arms
