//! Multi-sample seeded `proptest` strategies (`arb_*`) for saga progress records, store input forms, holder plan parameters, and member declarations in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE,
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use proptest::collection;
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;

use super::interface::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    IdempotencyStorePlanParams, IdempotencyStorePlanParamsConstructorParams, LeaseDurationBounds,
    LeaseDurationBoundsConstructorParams, MAX_INPUT_FINGERPRINT_SLOTS, MAX_LEASE_DURATION_MILLIS,
    MAX_RETENTION_DURATION_MILLIS, MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SCAN_BATCH_RECORDS,
    MAX_SINGLE_USE_CUSTODY_SLOTS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
    RetentionBounds, RetentionBoundsConstructorParams, SagaEscalationState, SagaRunLifecycleState,
    SagaRunProgressRecord, SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use super::mock_proptest::{
    arb_idempotency_namespace, arb_input_fingerprint_slot_form, arb_retention_and_lease_policy,
    arb_service_deduplication_form, arb_single_use_custody_slot_form,
};
use super::mock_proptest_records::{arb_idempotency_outcome_record_form, arb_stage_key_for_scope};

#[derive(Clone, Debug, PartialEq, Eq)]
struct TableConsistentCapabilitySets {
    tables: BTreeSet<IdempotencyRecordTableKind>,
    operations: BTreeSet<IdempotencyStoreOperationKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TimingWindowPair {
    lease_bounds: LeaseDurationBounds,
    retention_bounds: RetentionBounds,
}

/// Multi-sample seeded `proptest` strategy for [`SagaStageProgressEntry`].
pub fn arb_saga_stage_progress_entry() -> BoxedStrategy<SagaStageProgressEntry> {
    (
        0_u16..=63_u16,
        arb_stage_key_for_scope(IdempotencyScopeKind::StageExecution),
        sample::select(SagaStageProgressState::ALL.to_vec()),
    )
        .prop_map(|(topological_index, stage_key, progress_state)| {
            let compensation_key = match progress_state {
                SagaStageProgressState::CompensationInFlight
                | SagaStageProgressState::Compensated
                | SagaStageProgressState::CompensationUnresolvable => Some(
                    stage_key
                        .derive_child(ChildIdempotencyKeyParams {
                            child_scope_kind: IdempotencyScopeKind::SagaCompensation,
                            child_identity_label: b"compensate",
                            issued_at_unix_millis: stage_key.issued_at_unix_millis(),
                        })
                        .expect("StageExecution key derives SagaCompensation child key"),
                ),
                SagaStageProgressState::ProvisionallyCommitted
                | SagaStageProgressState::FinalizerInFlight
                | SagaStageProgressState::Finalized => None,
            };
            let finalizer_key = match progress_state {
                SagaStageProgressState::FinalizerInFlight | SagaStageProgressState::Finalized => {
                    Some(
                        stage_key
                            .derive_child(ChildIdempotencyKeyParams {
                                child_scope_kind: IdempotencyScopeKind::SagaFinalizer,
                                child_identity_label: b"finalize",
                                issued_at_unix_millis: stage_key.issued_at_unix_millis(),
                            })
                            .expect("StageExecution key derives SagaFinalizer child key"),
                    )
                }
                SagaStageProgressState::ProvisionallyCommitted
                | SagaStageProgressState::CompensationInFlight
                | SagaStageProgressState::Compensated
                | SagaStageProgressState::CompensationUnresolvable => None,
            };
            SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                topological_index,
                stage_key,
                compensation_key,
                finalizer_key,
                progress_state,
            })
            .expect("correlated child keys construct SagaStageProgressEntry")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`SagaRunProgressRecord`].
pub fn arb_saga_run_progress_record() -> BoxedStrategy<SagaRunProgressRecord> {
    let stage_count = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(MAX_SAGA_STAGE_PROGRESS_ENTRIES),
        2_usize..=6_usize,
    ];
    (
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        arb_idempotency_namespace(),
        arb_stage_key_for_scope(IdempotencyScopeKind::SagaRun),
        1_u64..=1_000_u64,
        0_u64..=60_000_u64,
        sample::select(SagaRunLifecycleState::ALL.to_vec()),
        sample::select(SagaEscalationState::ALL.to_vec()),
        stage_count.prop_flat_map(|count| {
            collection::vec(
                (
                    sample::select(SagaStageProgressState::ALL.to_vec()),
                    1_u16..=4_u16,
                ),
                count,
            )
        }),
    )
        .prop_map(
            |(
                record_version,
                namespace,
                run_key,
                fencing_seq,
                update_delta,
                lifecycle_state,
                raw_escalation,
                raw_stages,
            )| {
                let fencing_token =
                    boundary_wrappers::idempotency_primitives::FencingToken::try_new(
                        FencingTokenConstructorParams {
                            sequence: fencing_seq.max(INITIAL_FENCING_TOKEN_VALUE),
                        },
                    )
                    .expect("nonzero sequence constructs FencingToken");
                let mut next_topo = 0_u16;
                let mut compensable_stages = Vec::with_capacity(raw_stages.len());
                for (pos, (progress_state, step)) in raw_stages.into_iter().enumerate() {
                    if pos > 0 {
                        next_topo = next_topo.saturating_add(step);
                    }
                    let label = format!("saga-stage-{pos}");
                    let stage_key = run_key
                        .derive_child(ChildIdempotencyKeyParams {
                            child_scope_kind: IdempotencyScopeKind::StageExecution,
                            child_identity_label: label.as_bytes(),
                            issued_at_unix_millis: run_key.issued_at_unix_millis(),
                        })
                        .expect("SagaRun key derives StageExecution child key");
                    let compensation_key = match progress_state {
                        SagaStageProgressState::CompensationInFlight
                        | SagaStageProgressState::Compensated
                        | SagaStageProgressState::CompensationUnresolvable => Some(
                            stage_key
                                .derive_child(ChildIdempotencyKeyParams {
                                    child_scope_kind: IdempotencyScopeKind::SagaCompensation,
                                    child_identity_label: b"compensate",
                                    issued_at_unix_millis: run_key.issued_at_unix_millis(),
                                })
                                .expect("StageExecution key derives SagaCompensation child key"),
                        ),
                        SagaStageProgressState::ProvisionallyCommitted
                        | SagaStageProgressState::FinalizerInFlight
                        | SagaStageProgressState::Finalized => None,
                    };
                    let finalizer_key = match progress_state {
                        SagaStageProgressState::FinalizerInFlight
                        | SagaStageProgressState::Finalized => Some(
                            stage_key
                                .derive_child(ChildIdempotencyKeyParams {
                                    child_scope_kind: IdempotencyScopeKind::SagaFinalizer,
                                    child_identity_label: b"finalize",
                                    issued_at_unix_millis: run_key.issued_at_unix_millis(),
                                })
                                .expect("StageExecution key derives SagaFinalizer child key"),
                        ),
                        SagaStageProgressState::ProvisionallyCommitted
                        | SagaStageProgressState::CompensationInFlight
                        | SagaStageProgressState::Compensated
                        | SagaStageProgressState::CompensationUnresolvable => None,
                    };
                    compensable_stages.push(
                        SagaStageProgressEntry::try_new(SagaStageProgressEntryConstructorParams {
                            topological_index: next_topo,
                            stage_key,
                            compensation_key,
                            finalizer_key,
                            progress_state,
                        })
                        .expect("aligned child keys construct SagaStageProgressEntry"),
                    );
                }
                let has_unresolvable =
                    lifecycle_state == SagaRunLifecycleState::EscalatedUnresolvable
                        || compensable_stages.iter().any(|entry| {
                            entry.progress_state()
                                == SagaStageProgressState::CompensationUnresolvable
                        });
                let escalation_state =
                    if has_unresolvable && raw_escalation == SagaEscalationState::Clear {
                        SagaEscalationState::PendingOperatorAlert
                    } else {
                        raw_escalation
                    };
                let updated_at_unix_millis = run_key
                    .issued_at_unix_millis()
                    .saturating_add(update_delta);
                SagaRunProgressRecord::try_new(SagaRunProgressRecordConstructorParams {
                    record_version,
                    namespace,
                    run_key,
                    fencing_token,
                    updated_at_unix_millis,
                    lifecycle_state,
                    escalation_state,
                    compensable_stages,
                })
                .expect("correlated stage checkpoints and valid escalation construct SagaRunProgressRecord")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStoreInputForm`].
pub fn arb_idempotency_store_input_form() -> BoxedStrategy<IdempotencyStoreInputForm> {
    let stage_scopes = vec![
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    let acquire = (
        sample::select(stage_scopes.clone()),
        collection::vec(arb_input_fingerprint_slot_form(), 1..=3),
        collection::vec(arb_single_use_custody_slot_form(), 0..=2),
        option::of(arb_service_deduplication_form()),
        arb_idempotency_outcome_record_form(),
    )
        .prop_map(
            |(
                scope_kind,
                fingerprint_slots,
                custody_slots,
                deduplication_form,
                expected_outcome_form,
            )| {
                IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind,
                    fingerprint_slots,
                    custody_slots,
                    deduplication_form,
                    expected_outcome_form,
                }
            },
        );
    let resume = (
        sample::select(stage_scopes.clone()),
        collection::vec(arb_single_use_custody_slot_form(), 0..=2),
        arb_idempotency_outcome_record_form(),
    )
        .prop_map(
            |(scope_kind, custodied_input_slots, expected_outcome_form)| {
                IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind,
                    custodied_input_slots,
                    expected_outcome_form,
                }
            },
        );
    let renew = sample::select(stage_scopes.clone())
        .prop_map(|scope_kind| IdempotencyStoreInputForm::RenewStageLease { scope_kind });
    let settle = (
        sample::select(stage_scopes.clone()),
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        arb_idempotency_outcome_record_form(),
    )
        .prop_map(|(scope_kind, record_version, outcome_form)| {
            let observed_fact_kind = match outcome_form.arm_form() {
                IdempotencyOutcomeArmForm::OutputProducts { .. } => None,
                IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
                    Some(allowed_fact_kind.unwrap_or(ObservedSettlementFactKind::NoEffectObserved))
                }
            };
            IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind,
                record_version,
                outcome_form,
                observed_fact_kind,
            }
        });
    let claim = (
        sample::select(stage_scopes),
        collection::vec(arb_single_use_custody_slot_form(), 1..=3),
    )
        .prop_map(|(scope_kind, claimed_output_slots)| {
            IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind,
                claimed_output_slots,
            }
        });
    let max_saga_u16 = u16::try_from(MAX_SAGA_STAGE_PROGRESS_ENTRIES)
        .expect("MAX_SAGA_STAGE_PROGRESS_ENTRIES fits in u16");
    let checkpoint = (
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        0_u16..=max_saga_u16,
    )
        .prop_map(|(record_version, compensable_stage_count)| {
            IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version,
                compensable_stage_count,
            }
        });
    let list_lapsed = (
        sample::select(IdempotencyRecordTableKind::ALL.to_vec()),
        prop_oneof![
            Just(1_u16),
            Just(MAX_SCAN_BATCH_RECORDS),
            2_u16..MAX_SCAN_BATCH_RECORDS,
        ],
    )
        .prop_map(
            |(table_kind, max_records)| IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records,
            },
        );
    let purge_expired = (
        sample::select(IdempotencyRecordTableKind::ALL.to_vec()),
        prop_oneof![
            Just(1_u16),
            Just(MAX_SCAN_BATCH_RECORDS),
            2_u16..MAX_SCAN_BATCH_RECORDS,
        ],
    )
        .prop_map(
            |(table_kind, max_records)| IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind,
                max_records,
            },
        );
    prop_oneof![
        acquire,
        resume,
        renew,
        settle,
        claim,
        checkpoint,
        list_lapsed,
        purge_expired,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStoreOutputForm`].
pub fn arb_idempotency_store_output_form() -> BoxedStrategy<IdempotencyStoreOutputForm> {
    (
        arb_idempotency_namespace(),
        arb_idempotency_store_input_form(),
    )
        .prop_map(|(namespace, input_form)| match input_form {
            IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind,
                custody_slots,
                expected_outcome_form,
                ..
            } => IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace,
                scope_kind,
                custody_slots,
                expected_outcome_form,
            },
            IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind,
                custodied_input_slots,
                expected_outcome_form,
            } => IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace,
                scope_kind,
                custodied_input_slots,
                expected_outcome_form,
            },
            IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
                IdempotencyStoreOutputForm::StageLeaseRenewed {
                    namespace,
                    scope_kind,
                }
            }
            IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind,
                record_version,
                outcome_form,
                ..
            } => IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace,
                scope_kind,
                record_version,
                outcome_form,
            },
            IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind,
                claimed_output_slots,
            } => IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
                namespace,
                scope_kind,
                claimed_output_slots,
            },
            IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind,
                record_version,
                compensable_stage_count,
            } => IdempotencyStoreOutputForm::SagaRunCheckpointed {
                namespace,
                scope_kind,
                record_version,
                compensable_stage_count,
            },
            IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records,
            } => IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace,
                table_kind,
                max_records,
            },
            IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind,
                max_records,
            } => IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace,
                table_kind,
                max_records,
            },
        })
        .boxed()
}

fn arb_table_consistent_capability_sets() -> BoxedStrategy<TableConsistentCapabilitySets> {
    (
        collection::btree_set(
            sample::select(IdempotencyRecordTableKind::ALL.to_vec()),
            1..=2,
        ),
        collection::btree_set(
            sample::select(IdempotencyStoreOperationKind::ALL.to_vec()),
            1..=IdempotencyStoreOperationKind::ALL.len(),
        ),
    )
        .prop_map(|(mut tables, operations)| {
            for op in &operations {
                if let Some(required_table) = op.fixed_table_kind() {
                    tables.insert(required_table);
                }
            }
            TableConsistentCapabilitySets { tables, operations }
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStorePlanParams`].
pub fn arb_idempotency_store_plan_params() -> BoxedStrategy<IdempotencyStorePlanParams> {
    (
        arb_idempotency_namespace(),
        arb_retention_and_lease_policy(),
        arb_table_consistent_capability_sets(),
    )
        .prop_map(|(namespace, timing_policy, caps)| {
            IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
                namespace,
                timing_policy,
                admitted_tables: caps.tables,
                admitted_operations: caps.operations,
            })
            .expect("non-empty table-consistent sets construct IdempotencyStorePlanParams")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyStoreDeclaration`].
pub fn arb_idempotency_store_declaration() -> BoxedStrategy<IdempotencyStoreDeclaration> {
    let max_saga_u16 = u16::try_from(MAX_SAGA_STAGE_PROGRESS_ENTRIES)
        .expect("MAX_SAGA_STAGE_PROGRESS_ENTRIES fits in u16");
    let timing_windows = (
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
    )
        .prop_map(|(l1, l2, r1, r2)| {
            let lease_min = l1.min(l2);
            let lease_max = l1.max(l2);
            let ret_min = r1.min(r2);
            let ret_max = r1.max(r2).max(lease_min);
            let lease_bounds = LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
                min_millis: lease_min,
                max_millis: lease_max,
            })
            .expect("ordered lease bounds construct LeaseDurationBounds");
            let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
                min_millis: ret_min.min(ret_max),
                max_millis: ret_max,
            })
            .expect("ordered retention bounds construct RetentionBounds");
            TimingWindowPair {
                lease_bounds,
                retention_bounds,
            }
        });
    (
        sample::select(IdempotencyStoreIdentifier::ALL.to_vec()),
        arb_table_consistent_capability_sets(),
        timing_windows,
        1_usize..=MAX_INPUT_FINGERPRINT_SLOTS,
        1_usize..=MAX_SINGLE_USE_CUSTODY_SLOTS,
        1_u16..=max_saga_u16,
        1_u16..=MAX_SCAN_BATCH_RECORDS,
        any::<bool>(),
    )
        .prop_map(
            |(
                identifier,
                caps,
                timing,
                max_fingerprint_slots,
                max_single_use_custody_slots,
                max_saga_compensable_stages,
                max_scan_batch_records,
                can_raise_post_admission_failure,
            )| {
                IdempotencyStoreDeclaration::try_new(IdempotencyStoreDeclarationConstructorParams {
                    identifier,
                    supported_tables: caps.tables,
                    supported_operations: caps.operations,
                    supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
                    lease_duration_bounds: timing.lease_bounds,
                    retention_bounds: timing.retention_bounds,
                    max_fingerprint_slots,
                    max_single_use_custody_slots,
                    max_saga_compensable_stages,
                    max_scan_batch_records,
                    enforces_at_rest_secret_encryption: true,
                    can_raise_post_admission_failure,
                })
                .expect("bounded capabilities and mandatory encryption construct declaration")
            },
        )
        .boxed()
}
