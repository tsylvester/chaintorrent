//! Unit tests covering closed-set ordering, canonical names, disposition predicates, projections, and outcome counters for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;

use crate::declaration::{InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode};
use crate::error::{
    InstallStageError, InstallStagePostEffectMemberErrorParamsOverrides,
    build_install_stage_post_effect_member_error_params,
};

use super::interface::{
    InstallStageEscalationKind, InstallStageEscalationReason, InstallStageOutputConformanceFailure,
    InstallStageReconcileDisposition, InstallStageReconcileEntryOutcome, InstallStageReconcileMode,
    InstallStageReconcileTarget,
};
use super::mock::{
    EscalationNeededEntryOverrides, FencingSupersededEntryOverrides,
    InstallStageReconcileOutcomeOverrides, LiveLeaseSkippedEntryOverrides,
    RecordAbsentEntryOverrides, build_already_settled_failure_entry,
    build_already_settled_output_entry, build_escalation_needed_entry,
    build_fencing_superseded_entry, build_install_stage_reconcile_outcome,
    build_live_lease_skipped_entry, build_reconciled_failure_entry, build_reconciled_output_entry,
    build_record_absent_entry, build_retryable_failure_entry,
};
use super::test_harness::{INITIAL_TEST_UNIX_MILLIS, make_execution_key};

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on closed reconciliation enums match strictly ascending derived Ord and BTreeSet iteration, and totally ordered entry structs order deterministically by field order.
/// Arrange: ALL arrays for all four closed enums plus pairs of LiveLeaseSkippedEntry, FencingSupersededEntry, and RecordAbsentEntry differing in single fields.
/// Act: compare adjacent ALL pairs, collect reversed variants into BTreeSets, and compare entry struct pairs.
/// Assert: every ALL array equals its BTreeSet iteration in strictly ascending order and single-field entry comparisons rank deterministically.
#[test]
fn closed_set_all_arrays_and_ordered_entries_match_canonical_ord() {
    // Arrange
    let k1 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x10_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let k2 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x20_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let t1 = FencingToken::initial();
    let t2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let live_early = build_live_lease_skipped_entry(LiveLeaseSkippedEntryOverrides {
        stage_key: Some(k1),
        active_fencing_token: Some(Some(t1)),
        lease_expires_at_unix_millis: Some(Some(1_000_u64)),
    });
    let live_late = build_live_lease_skipped_entry(LiveLeaseSkippedEntryOverrides {
        stage_key: Some(k1),
        active_fencing_token: Some(Some(t1)),
        lease_expires_at_unix_millis: Some(Some(2_000_u64)),
    });
    let sup_low = build_fencing_superseded_entry(FencingSupersededEntryOverrides {
        stage_key: Some(k1),
        reclaimed_fencing_token: Some(t1),
        superseding_fencing_token: Some(Some(t2)),
    });
    let sup_high = build_fencing_superseded_entry(FencingSupersededEntryOverrides {
        stage_key: Some(k2),
        reclaimed_fencing_token: Some(t1),
        superseding_fencing_token: Some(Some(t2)),
    });
    let abs_low = build_record_absent_entry(RecordAbsentEntryOverrides {
        stage_key: Some(k1),
    });
    let abs_high = build_record_absent_entry(RecordAbsentEntryOverrides {
        stage_key: Some(k2),
    });

    // Act
    let modes_set: Vec<_> = InstallStageReconcileMode::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let dispositions_set: Vec<_> = InstallStageReconcileDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let conformance_set: Vec<_> = InstallStageOutputConformanceFailure::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let escalation_set: Vec<_> = InstallStageEscalationKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        modes_set.as_slice(),
        InstallStageReconcileMode::ALL.as_slice()
    );
    assert_eq!(
        dispositions_set.as_slice(),
        InstallStageReconcileDisposition::ALL.as_slice()
    );
    assert_eq!(
        conformance_set.as_slice(),
        InstallStageOutputConformanceFailure::ALL.as_slice()
    );
    assert_eq!(
        escalation_set.as_slice(),
        InstallStageEscalationKind::ALL.as_slice()
    );
    for pair in InstallStageReconcileDisposition::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in InstallStageOutputConformanceFailure::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in InstallStageEscalationKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(live_early < live_late);
    assert!(sup_low < sup_high);
    assert!(abs_low < abs_high);
} // closed_set_all_arrays_and_ordered_entries_match_canonical_ord

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-IDENTIFIER-NAMES@v3
/// Contract: every closed variant of all four reconciliation identifier enums maps via name() to its distinct canonical lowercase snake-case &'static str.
/// Arrange: ALL arrays for InstallStageReconcileMode, InstallStageReconcileDisposition, InstallStageOutputConformanceFailure, and InstallStageEscalationKind.
/// Act: collect name() over every variant in each enum.
/// Assert: each name sequence matches the documented canonical spellings with zero duplicates.
#[test]
fn closed_reconcile_identifiers_expose_distinct_canonical_names() {
    // Arrange
    let expected_modes = ["single_key", "lapsed_batch"];
    let expected_dispositions = [
        "already_settled_output",
        "already_settled_failure",
        "reconciled_output",
        "reconciled_failure",
        "live_lease_skipped",
        "fencing_superseded",
        "record_absent",
        "retryable_failure",
        "escalation_needed",
    ];
    let expected_conformance = [
        "member_identifier_mismatch",
        "operation_mismatch",
        "surface_or_mode_mismatch",
        "finality_or_scope_mismatch",
        "fencing_token_mismatch",
        "outcome_version_mismatch",
        "output_slot_set_mismatch",
        "non_public_multi_use_output_slot",
        "invalid_checkpoint_ledger",
        "service_action_bound_exceeded",
        "settlement_precedes_key_issue",
    ];
    let expected_escalations = [
        "key_payload_mismatch",
        "unexpected_saga_run_record",
        "execution_scope_disallowed",
        "custody_form_mismatch",
        "non_monotonic_fencing_token",
        "output_conformance_rejected",
        "stage_value_refusal",
        "stage_post_effect_failure",
        "stage_ambiguous_in_flight_failure",
        "store_protocol_error",
    ];

    // Act
    let actual_modes: Vec<_> = InstallStageReconcileMode::ALL
        .into_iter()
        .map(InstallStageReconcileMode::name)
        .collect();
    let actual_dispositions: Vec<_> = InstallStageReconcileDisposition::ALL
        .into_iter()
        .map(InstallStageReconcileDisposition::name)
        .collect();
    let actual_conformance: Vec<_> = InstallStageOutputConformanceFailure::ALL
        .into_iter()
        .map(InstallStageOutputConformanceFailure::name)
        .collect();
    let actual_escalations: Vec<_> = InstallStageEscalationKind::ALL
        .into_iter()
        .map(InstallStageEscalationKind::name)
        .collect();

    // Assert
    assert_eq!(actual_modes.as_slice(), expected_modes.as_slice());
    assert_eq!(
        actual_dispositions.as_slice(),
        expected_dispositions.as_slice()
    );
    assert_eq!(
        actual_conformance.as_slice(),
        expected_conformance.as_slice()
    );
    assert_eq!(
        actual_escalations.as_slice(),
        expected_escalations.as_slice()
    );
} // closed_reconcile_identifiers_expose_distinct_canonical_names

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-DISPOSITION-SETTLED-PREDICATE, BRANCH-DISPOSITION-ESCALATION-PREDICATE
/// Contract: InstallStageReconcileDisposition::is_settled returns true solely for the four settled variants and requires_operator_escalation returns true solely for EscalationNeeded.
/// Arrange: every variant in InstallStageReconcileDisposition::ALL.
/// Act: evaluate is_settled() and requires_operator_escalation() across ALL.
/// Assert: settled matches exactly the four settled dispositions and escalation matches solely EscalationNeeded.
#[test]
fn disposition_predicates_partition_settled_and_escalation_exactly() {
    // Arrange
    let all = InstallStageReconcileDisposition::ALL;

    // Act
    let settled: Vec<_> = all.into_iter().filter(|d| d.is_settled()).collect();
    let escalated: Vec<_> = all
        .into_iter()
        .filter(|d| d.requires_operator_escalation())
        .collect();

    // Assert
    assert_eq!(
        settled,
        vec![
            InstallStageReconcileDisposition::AlreadySettledOutput,
            InstallStageReconcileDisposition::AlreadySettledFailure,
            InstallStageReconcileDisposition::ReconciledOutput,
            InstallStageReconcileDisposition::ReconciledFailure,
        ]
    );
    assert_eq!(
        escalated,
        vec![InstallStageReconcileDisposition::EscalationNeeded]
    );
} // disposition_predicates_partition_settled_and_escalation_exactly

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-TARGET-AND-ENTRY-PROJECTIONS, BRANCH-OUTCOME-SUMMARY-COUNTERS
/// Contract: Target::mode, EscalationReason::kind, EntryOutcome::disposition/stage_key, and Outcome summary counters project exact closed discriminants, keys, and counts across all nine entry variants.
/// Arrange: both Target variants, all ten InstallStageEscalationReason variants, and an InstallStageReconcileOutcome containing one entry of each of the nine entry outcome variants.
/// Act: evaluate mode(), kind(), disposition(), stage_key(), settled_count(), escalation_needed_count(), retryable_failure_count(), and has_escalations().
/// Assert: every projection matches its variant discriminant and key, and counts equal (settled=4, escalation=1, retryable=1, has_escalations=true) and empty outcome reports has_escalations=false.
#[test]
fn target_reason_entry_projections_and_outcome_counters_are_exact() {
    // Arrange
    let exec_key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x31_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let single_target = InstallStageReconcileTarget::SingleKey {
        execution_key: exec_key,
        expected_fingerprint: None,
    };
    let batch_target = InstallStageReconcileTarget::LapsedBatch {
        batch_limit: 8_u16,
        resume_after_key: None,
        filter: None,
    };
    let all_reasons = [
        InstallStageEscalationReason::KeyPayloadMismatch {
            stage_key: exec_key.into_stage_idempotency_key(),
        },
        InstallStageEscalationReason::UnexpectedSagaRunRecord {
            record_key: saga_key,
        },
        InstallStageEscalationReason::ExecutionScopeDisallowed {
            key_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            plan_scope: ExecutionIdempotencyScopeKind::StageExecution,
            finality_mode: InstallStageFinalityMode::Resumable,
        },
        InstallStageEscalationReason::CustodyFormMismatch {
            expected_slot_count: 1_usize,
            actual_slot_count: 0_usize,
            operating_mode: InstallOperatingMode::FullNetworked,
        },
        InstallStageEscalationReason::NonMonotonicFencingToken {
            previous_lapsed_token: FencingToken::initial(),
            returned_token: FencingToken::initial(),
        },
        InstallStageEscalationReason::OutputConformanceRejected {
            check: InstallStageOutputConformanceFailure::FencingTokenMismatch,
        },
        InstallStageEscalationReason::StageValueRefusal {
            source: Box::new(crate::error::build_install_stage_error(Default::default())),
        },
        InstallStageEscalationReason::StagePostEffectFailure {
            source: Box::new(InstallStageError::settled_post_effect_member(
                build_install_stage_post_effect_member_error_params(
                    InstallStagePostEffectMemberErrorParamsOverrides {
                        operation: Some(Some(InstallOperationKind::CleanInstall)),
                        checkpoint: Some(None),
                        ..Default::default()
                    },
                ),
            )),
        },
        InstallStageEscalationReason::StageAmbiguousInFlightFailure {
            source: Box::new(InstallStageError::ambiguous_in_flight_member(
                build_install_stage_post_effect_member_error_params(
                    InstallStagePostEffectMemberErrorParamsOverrides {
                        operation: Some(Some(InstallOperationKind::CleanInstall)),
                        checkpoint: Some(None),
                        ..Default::default()
                    },
                ),
            )),
        },
        InstallStageEscalationReason::StoreProtocolError {
            operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            source: Box::new(
                idempotency_store_port::error::build_idempotency_store_error(Default::default()),
            ),
        },
    ];
    let entries = vec![
        InstallStageReconcileEntryOutcome::AlreadySettledOutput(Box::new(
            build_already_settled_output_entry(Default::default()),
        )),
        InstallStageReconcileEntryOutcome::AlreadySettledFailure(Box::new(
            build_already_settled_failure_entry(Default::default()),
        )),
        InstallStageReconcileEntryOutcome::ReconciledOutput(Box::new(
            build_reconciled_output_entry(Default::default()),
        )),
        InstallStageReconcileEntryOutcome::ReconciledFailure(Box::new(
            build_reconciled_failure_entry(Default::default()),
        )),
        InstallStageReconcileEntryOutcome::LiveLeaseSkipped(build_live_lease_skipped_entry(
            Default::default(),
        )),
        InstallStageReconcileEntryOutcome::FencingSuperseded(build_fencing_superseded_entry(
            Default::default(),
        )),
        InstallStageReconcileEntryOutcome::RecordAbsent(build_record_absent_entry(
            Default::default(),
        )),
        InstallStageReconcileEntryOutcome::RetryableFailure(Box::new(
            build_retryable_failure_entry(Default::default()),
        )),
        InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
            build_escalation_needed_entry(EscalationNeededEntryOverrides {
                stage_key: Some(saga_key),
                reason: Some(InstallStageEscalationReason::UnexpectedSagaRunRecord {
                    record_key: saga_key,
                }),
                ..Default::default()
            }),
        )),
    ];
    let outcome = build_install_stage_reconcile_outcome(InstallStageReconcileOutcomeOverrides {
        entries: Some(entries),
        ..Default::default()
    });
    let empty_outcome = build_install_stage_reconcile_outcome(Default::default());

    // Act
    let reason_kinds: Vec<_> = all_reasons
        .iter()
        .map(InstallStageEscalationReason::kind)
        .collect();
    let dispositions: Vec<_> = outcome
        .entries
        .iter()
        .map(InstallStageReconcileEntryOutcome::disposition)
        .collect();
    let first_key = outcome
        .entries
        .first()
        .map(InstallStageReconcileEntryOutcome::stage_key);
    let last_key = outcome
        .entries
        .last()
        .map(InstallStageReconcileEntryOutcome::stage_key);

    // Assert
    assert_eq!(single_target.mode(), InstallStageReconcileMode::SingleKey);
    assert_eq!(batch_target.mode(), InstallStageReconcileMode::LapsedBatch);
    assert_eq!(
        reason_kinds.as_slice(),
        InstallStageEscalationKind::ALL.as_slice()
    );
    assert_eq!(
        dispositions.as_slice(),
        InstallStageReconcileDisposition::ALL.as_slice()
    );
    assert!(first_key.is_some());
    assert_eq!(last_key, Some(saga_key));
    assert_eq!(outcome.settled_count(), 4_usize);
    assert_eq!(outcome.escalation_needed_count(), 1_usize);
    assert_eq!(outcome.retryable_failure_count(), 1_usize);
    assert!(outcome.has_escalations());
    assert!(!empty_outcome.has_escalations());
} // target_reason_entry_projections_and_outcome_counters_are_exact
