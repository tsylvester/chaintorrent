//! Multi-sample seeded `proptest` valid settings generators and runner configuration for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, LeaseDurationBounds,
    LeaseDurationBoundsConstructorParams, MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS,
    MAX_SCAN_BATCH_RECORDS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams, RetentionBounds,
    RetentionBoundsConstructorParams, arb_idempotency_namespace,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use proptest::test_runner::{Config, FileFailurePersistence};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    DEFAULT_SCAN_BATCH_RECORDS, MAX_ADMITTED_OPERATIONS_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS, RedbIdempotencyStoreSettings,
    RedbIdempotencyStoreSettingsConstructorParams,
};
use super::mock::{RedbSettingsJsonDocumentOverrides, build_redb_settings_json_document};

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";

/// Returns the `proptest` runner configuration enabling persisted regression-fixture replay before new seeded cases.
#[must_use]
pub fn settings_proptest_config(source_file: &'static str) -> Config {
    Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(source_file),
        ..Config::default()
    }
}

fn arb_valid_tables_and_operations() -> BoxedStrategy<(
    BTreeSet<IdempotencyRecordTableKind>,
    BTreeSet<IdempotencyStoreOperationKind>,
)> {
    let stage_only_ops = [
        IdempotencyStoreOperationKind::AcquireStageLease,
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::RenewStageLease,
        IdempotencyStoreOperationKind::SettleStageOutcome,
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        IdempotencyStoreOperationKind::ListLapsedRecords,
        IdempotencyStoreOperationKind::PurgeExpiredRecords,
    ];
    let saga_only_ops = [
        IdempotencyStoreOperationKind::CheckpointSagaRun,
        IdempotencyStoreOperationKind::ListLapsedRecords,
        IdempotencyStoreOperationKind::PurgeExpiredRecords,
    ];
    let stage_only = collection::btree_set(sample::select(stage_only_ops.to_vec()), 1..=7)
        .prop_map(|ops| {
            (
                BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
                ops,
            )
        });
    let saga_only = collection::btree_set(sample::select(saga_only_ops.to_vec()), 1..=3)
        .prop_map(|ops| (BTreeSet::from([IdempotencyRecordTableKind::SagaRuns]), ops));
    let both_tables = collection::btree_set(
        sample::select(IdempotencyStoreOperationKind::ALL.to_vec()),
        1..=MAX_ADMITTED_OPERATIONS_ENTRIES,
    )
    .prop_map(|ops| (IdempotencyRecordTableKind::ALL.into_iter().collect(), ops));

    prop_oneof![stage_only, saga_only, both_tables].boxed()
}

fn arb_valid_timing_tuple() -> BoxedStrategy<(
    LeaseDurationBounds,
    RetentionBounds,
    RetentionAndLeasePolicy,
)> {
    let min_boundary = Just((
        MIN_LEASE_DURATION_MILLIS,
        MIN_LEASE_DURATION_MILLIS,
        MIN_LEASE_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS,
    ));
    let max_boundary = Just((
        MAX_LEASE_DURATION_MILLIS,
        MAX_LEASE_DURATION_MILLIS,
        MAX_LEASE_DURATION_MILLIS,
        MAX_RETENTION_DURATION_MILLIS,
        MAX_RETENTION_DURATION_MILLIS,
        MAX_RETENTION_DURATION_MILLIS,
    ));
    let shipped_defaults = Just((
        DEFAULT_MIN_LEASE_DURATION_MILLIS,
        DEFAULT_MAX_LEASE_DURATION_MILLIS,
        DEFAULT_LEASE_DURATION_MILLIS,
        DEFAULT_MIN_RETENTION_DURATION_MILLIS,
        DEFAULT_MAX_RETENTION_DURATION_MILLIS,
        DEFAULT_RETENTION_DURATION_MILLIS,
    ));
    let interior = (
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
    )
        .prop_flat_map(|(la, lb, ra, rb)| {
            let min_lease = la.min(lb);
            let max_lease = la.max(lb);
            let min_ret = ra.min(rb);
            let max_ret = ra.max(rb);
            let effective_max_ret = max_ret.max(min_lease);
            let effective_min_ret = min_ret.min(effective_max_ret);
            let effective_max_lease = max_lease.min(effective_max_ret);
            (min_lease..=effective_max_lease).prop_flat_map(move |default_lease| {
                let low_ret = effective_min_ret.max(default_lease);
                (low_ret..=effective_max_ret).prop_map(move |default_ret| {
                    (
                        min_lease,
                        max_lease,
                        default_lease,
                        effective_min_ret,
                        effective_max_ret,
                        default_ret,
                    )
                })
            })
        });

    prop_oneof![min_boundary, max_boundary, shipped_defaults, interior]
        .prop_map(
            |(min_lease, max_lease, default_lease, min_ret, max_ret, default_ret)| {
                let lease_bounds =
                    LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
                        min_millis: min_lease,
                        max_millis: max_lease,
                    })
                    .expect("generated lease bounds are valid");
                let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
                    min_millis: min_ret,
                    max_millis: max_ret,
                })
                .expect("generated retention bounds are valid");
                let policy = RetentionAndLeasePolicy::try_new(
                    RetentionAndLeasePolicyConstructorParams {
                        lease_duration_millis: default_lease,
                        retention_duration_millis: default_ret,
                    },
                )
                .expect(
                    "generated timing policy satisfies global and retention >= lease invariants",
                );
                (lease_bounds, retention_bounds, policy)
            },
        )
        .boxed()
}

fn arb_valid_call_deadline_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_CALL_DEADLINE_MILLIS),
        Just(DEFAULT_CALL_DEADLINE_MILLIS),
        Just(MAX_CALL_DEADLINE_MILLIS),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
    ]
    .boxed()
}

fn arb_valid_scan_batch_records() -> BoxedStrategy<u16> {
    prop_oneof![
        Just(MIN_SCAN_BATCH_RECORDS),
        Just(DEFAULT_SCAN_BATCH_RECORDS),
        Just(MAX_SCAN_BATCH_RECORDS),
        MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy emitting valid [`RedbIdempotencyStoreSettings`] values across every boundary extreme and interior range.
pub fn arb_redb_idempotency_store_settings() -> BoxedStrategy<RedbIdempotencyStoreSettings> {
    (
        arb_idempotency_namespace(),
        arb_valid_tables_and_operations(),
        arb_valid_timing_tuple(),
        arb_valid_call_deadline_millis(),
        arb_valid_scan_batch_records(),
    )
        .prop_map(
            |(
                namespace,
                (admitted_tables, admitted_operations),
                (lease_duration_bounds, retention_bounds, default_timing_policy),
                call_deadline_millis,
                max_scan_batch_records,
            )| {
                RedbIdempotencyStoreSettings::try_new(
                    RedbIdempotencyStoreSettingsConstructorParams {
                        namespace,
                        admitted_tables,
                        admitted_operations,
                        lease_duration_bounds,
                        retention_bounds,
                        default_timing_policy,
                        call_deadline_millis,
                        max_scan_batch_records,
                    },
                )
                .expect("generated RedbIdempotencyStoreSettingsConstructorParams are valid")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy emitting valid [`serde_json::Value`] settings documents covering explicit values and omitted shipped-default subsets across all valid table/operation sets.
pub fn arb_valid_redb_settings_json_document() -> BoxedStrategy<serde_json::Value> {
    let required_only = (
        arb_idempotency_namespace(),
        arb_valid_tables_and_operations(),
    )
        .prop_map(|(namespace, (admitted_tables, admitted_operations))| {
            build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
                namespace: Some(namespace),
                admitted_tables: Some(admitted_tables),
                admitted_operations: Some(admitted_operations),
                min_lease_duration_millis: Some(None),
                max_lease_duration_millis: Some(None),
                min_retention_duration_millis: Some(None),
                max_retention_duration_millis: Some(None),
                default_lease_duration_millis: Some(None),
                default_retention_duration_millis: Some(None),
                call_deadline_millis: Some(None),
                max_scan_batch_records: Some(None),
            })
        });

    let all_explicit = arb_redb_idempotency_store_settings().prop_map(|settings| {
        build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
            namespace: Some(settings.plan_params().namespace().clone()),
            admitted_tables: Some(settings.plan_params().admitted_tables().clone()),
            admitted_operations: Some(settings.plan_params().admitted_operations().clone()),
            min_lease_duration_millis: Some(Some(settings.lease_duration_bounds().min_millis())),
            max_lease_duration_millis: Some(Some(settings.lease_duration_bounds().max_millis())),
            min_retention_duration_millis: Some(Some(settings.retention_bounds().min_millis())),
            max_retention_duration_millis: Some(Some(settings.retention_bounds().max_millis())),
            default_lease_duration_millis: Some(Some(
                settings
                    .plan_params()
                    .timing_policy()
                    .lease_duration_millis(),
            )),
            default_retention_duration_millis: Some(Some(
                settings
                    .plan_params()
                    .timing_policy()
                    .retention_duration_millis(),
            )),
            call_deadline_millis: Some(Some(settings.call_deadline_millis())),
            max_scan_batch_records: Some(Some(settings.max_scan_batch_records())),
        })
    });

    let partial_omissions = (
        arb_idempotency_namespace(),
        arb_valid_tables_and_operations(),
        any::<[bool; 8]>(),
        MIN_LEASE_DURATION_MILLIS..=DEFAULT_LEASE_DURATION_MILLIS,
        DEFAULT_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS,
        MIN_RETENTION_DURATION_MILLIS..=DEFAULT_RETENTION_DURATION_MILLIS,
        DEFAULT_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS,
        arb_valid_call_deadline_millis(),
        arb_valid_scan_batch_records(),
    )
        .prop_flat_map(
            |(
                namespace,
                (admitted_tables, admitted_operations),
                present,
                explicit_min_lease,
                explicit_max_lease,
                explicit_min_ret,
                explicit_max_ret,
                explicit_deadline,
                explicit_scan_batch,
            )| {
                let pick = |flag: bool, explicit: u64, default: u64| {
                    if flag { explicit } else { default }
                };
                let effective_min_lease = pick(
                    present[0],
                    explicit_min_lease,
                    DEFAULT_MIN_LEASE_DURATION_MILLIS,
                );
                let effective_max_lease = pick(
                    present[1],
                    explicit_max_lease,
                    DEFAULT_MAX_LEASE_DURATION_MILLIS,
                );
                let effective_min_ret = pick(
                    present[2],
                    explicit_min_ret,
                    DEFAULT_MIN_RETENTION_DURATION_MILLIS,
                );
                let effective_max_ret = pick(
                    present[3],
                    explicit_max_ret,
                    DEFAULT_MAX_RETENTION_DURATION_MILLIS,
                );
                let lease_ceiling = effective_max_lease.min(pick(
                    present[5],
                    effective_max_ret,
                    DEFAULT_RETENTION_DURATION_MILLIS,
                ));
                (effective_min_lease..=lease_ceiling).prop_flat_map(move |explicit_def_lease| {
                    let effective_def_lease = pick(
                        present[4],
                        explicit_def_lease,
                        DEFAULT_LEASE_DURATION_MILLIS,
                    );
                    let low_ret = effective_min_ret.max(effective_def_lease);
                    let ns = namespace.clone();
                    let tables = admitted_tables.clone();
                    let ops = admitted_operations.clone();
                    (low_ret..=effective_max_ret).prop_map(move |explicit_def_ret| {
                        build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
                            namespace: Some(ns.clone()),
                            admitted_tables: Some(tables.clone()),
                            admitted_operations: Some(ops.clone()),
                            min_lease_duration_millis: Some(
                                present[0].then_some(explicit_min_lease),
                            ),
                            max_lease_duration_millis: Some(
                                present[1].then_some(explicit_max_lease),
                            ),
                            min_retention_duration_millis: Some(
                                present[2].then_some(explicit_min_ret),
                            ),
                            max_retention_duration_millis: Some(
                                present[3].then_some(explicit_max_ret),
                            ),
                            default_lease_duration_millis: Some(
                                present[4].then_some(explicit_def_lease),
                            ),
                            default_retention_duration_millis: Some(
                                present[5].then_some(explicit_def_ret),
                            ),
                            call_deadline_millis: Some(present[6].then_some(explicit_deadline)),
                            max_scan_batch_records: Some(present[7].then_some(explicit_scan_batch)),
                        })
                    })
                })
            },
        );

    prop_oneof![required_only, all_explicit, partial_omissions].boxed()
}
