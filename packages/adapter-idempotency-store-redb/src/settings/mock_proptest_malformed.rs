//! Multi-sample seeded `proptest` malformed settings JSON generators covering every refusal arm of [`super::RedbSettingsAdmissionError`].

use std::collections::{BTreeMap, BTreeSet};

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, MAX_SCAN_BATCH_RECORDS,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use proptest::strategy::Union;

use super::interface::{
    MAX_ADMITTED_OPERATIONS_ENTRIES, MAX_ADMITTED_TABLES_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MIN_CALL_DEADLINE_MILLIS, RedbSettingKey,
};
use super::mock::{RedbSettingsJsonDocumentCorruptions, invalidate_redb_settings_json_document};

pub(super) fn corrupt_field(key: RedbSettingKey, value: serde_json::Value) -> serde_json::Value {
    corrupt_fields([(key, value)])
}

pub(super) fn corrupt_fields<const N: usize>(
    overrides: [(RedbSettingKey, serde_json::Value); N],
) -> serde_json::Value {
    invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
        field_overrides: overrides
            .into_iter()
            .map(|(key, value)| (key.name().to_owned(), value))
            .collect(),
        ..Default::default()
    })
}

fn arb_non_object_document() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(n.into())),
        Just(serde_json::Value::String("redb".to_owned())),
        Just(serde_json::Value::Array(Vec::new())),
    ]
    .prop_map(|replacement| {
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            replacement_document: Some(replacement),
            ..Default::default()
        })
    })
    .boxed()
}

fn arb_too_many_keys_document() -> BoxedStrategy<serde_json::Value> {
    (1_u64..=4_u64)
        .prop_map(|extra_count| {
            let mut extra_entries = BTreeMap::new();
            for idx in 0_u64..extra_count {
                extra_entries.insert(
                    format!("extra_key_{idx}"),
                    serde_json::Value::Number(idx.into()),
                );
            }
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                extra_entries,
                ..Default::default()
            })
        })
        .boxed()
}

fn arb_unknown_key_document() -> BoxedStrategy<serde_json::Value> {
    sample::select(vec![
        "db_path",
        "NAMESPACE",
        "call_deadline_ms",
        "max_scan_batch",
        "timeout",
    ])
    .prop_map(|unknown_key| {
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            remove_keys: BTreeSet::from([RedbSettingKey::MaxScanBatchRecords.name().to_owned()]),
            extra_entries: BTreeMap::from([(
                unknown_key.to_owned(),
                serde_json::Value::Number(1_u64.into()),
            )]),
            ..Default::default()
        })
    })
    .boxed()
}

fn arb_missing_required_document() -> BoxedStrategy<serde_json::Value> {
    sample::select(vec![
        RedbSettingKey::Namespace,
        RedbSettingKey::AdmittedTables,
        RedbSettingKey::AdmittedOperations,
    ])
    .prop_map(|missing_key| {
        invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
            remove_keys: BTreeSet::from([missing_key.name().to_owned()]),
            ..Default::default()
        })
    })
    .boxed()
}

fn arb_invalid_field_type_document() -> BoxedStrategy<serde_json::Value> {
    let bad_namespace = sample::select(vec![
        serde_json::Value::Null,
        serde_json::json!(true),
        serde_json::json!(7_u64),
        serde_json::json!([]),
        serde_json::json!({}),
    ])
    .prop_map(|bad_val| corrupt_field(RedbSettingKey::Namespace, bad_val));

    let bad_array_field = (
        sample::select(vec![
            RedbSettingKey::AdmittedTables,
            RedbSettingKey::AdmittedOperations,
        ]),
        sample::select(vec![
            serde_json::json!(IdempotencyRecordTableKind::StageLeasesAndOutcomes.name()),
            serde_json::Value::Null,
            serde_json::json!([1_u64]),
            serde_json::json!([false]),
        ]),
    )
        .prop_map(|(key, bad_val)| corrupt_field(key, bad_val));

    let bad_u64_field = (
        sample::select(vec![
            RedbSettingKey::MinLeaseDurationMillis,
            RedbSettingKey::MaxLeaseDurationMillis,
            RedbSettingKey::MinRetentionDurationMillis,
            RedbSettingKey::MaxRetentionDurationMillis,
            RedbSettingKey::DefaultLeaseDurationMillis,
            RedbSettingKey::DefaultRetentionDurationMillis,
            RedbSettingKey::CallDeadlineMillis,
            RedbSettingKey::MaxScanBatchRecords,
        ]),
        sample::select(vec![
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("5000"),
            serde_json::json!(-1_i64),
            serde_json::json!(12.5),
            serde_json::json!([]),
            serde_json::json!({}),
        ]),
    )
        .prop_map(|(key, bad_val)| corrupt_field(key, bad_val));

    prop_oneof![bad_namespace, bad_array_field, bad_u64_field].boxed()
}

fn arb_array_too_long_document() -> BoxedStrategy<serde_json::Value> {
    let tables_overflow =
        (MAX_ADMITTED_TABLES_ENTRIES.saturating_add(1)..=5_usize).prop_map(|len| {
            corrupt_field(
                RedbSettingKey::AdmittedTables,
                serde_json::Value::Array(vec![
                    serde_json::json!(
                        IdempotencyRecordTableKind::StageLeasesAndOutcomes.name()
                    );
                    len
                ]),
            )
        });
    let operations_overflow = (MAX_ADMITTED_OPERATIONS_ENTRIES.saturating_add(1)..=12_usize)
        .prop_map(|len| {
            corrupt_field(
                RedbSettingKey::AdmittedOperations,
                serde_json::Value::Array(vec![
                    serde_json::json!(
                        IdempotencyStoreOperationKind::AcquireStageLease.name()
                    );
                    len
                ]),
            )
        });
    prop_oneof![tables_overflow, operations_overflow].boxed()
}

fn arb_duplicate_entry_document() -> BoxedStrategy<serde_json::Value> {
    let dup_table = sample::select(IdempotencyRecordTableKind::ALL.to_vec()).prop_map(|table| {
        corrupt_field(
            RedbSettingKey::AdmittedTables,
            serde_json::json!([table.name(), table.name()]),
        )
    });
    let dup_operation =
        sample::select(IdempotencyStoreOperationKind::ALL.to_vec()).prop_map(|op| {
            corrupt_field(
                RedbSettingKey::AdmittedOperations,
                serde_json::json!([op.name(), op.name()]),
            )
        });
    prop_oneof![dup_table, dup_operation].boxed()
}

fn arb_declaration_refusal_document() -> BoxedStrategy<serde_json::Value> {
    let bad_namespace = sample::select(vec!["", "Bad.Namespace", "a..b", "-leading"])
        .prop_map(|bad_ns| corrupt_field(RedbSettingKey::Namespace, serde_json::json!(bad_ns)))
        .boxed();
    let static_refusals = [
        corrupt_field(
            RedbSettingKey::AdmittedTables,
            serde_json::json!(["unknown_table"]),
        ),
        corrupt_field(
            RedbSettingKey::AdmittedOperations,
            serde_json::json!(["unknown_operation"]),
        ),
        corrupt_field(RedbSettingKey::AdmittedTables, serde_json::json!([])),
        corrupt_field(RedbSettingKey::AdmittedOperations, serde_json::json!([])),
        corrupt_fields([
            (
                RedbSettingKey::AdmittedTables,
                serde_json::json!([IdempotencyRecordTableKind::StageLeasesAndOutcomes.name()]),
            ),
            (
                RedbSettingKey::AdmittedOperations,
                serde_json::json!([IdempotencyStoreOperationKind::CheckpointSagaRun.name()]),
            ),
        ]),
        corrupt_fields([
            (
                RedbSettingKey::MinLeaseDurationMillis,
                serde_json::json!(10_000_u64),
            ),
            (
                RedbSettingKey::MaxLeaseDurationMillis,
                serde_json::json!(5_000_u64),
            ),
        ]),
        corrupt_fields([
            (
                RedbSettingKey::MinRetentionDurationMillis,
                serde_json::json!(100_000_u64),
            ),
            (
                RedbSettingKey::MaxRetentionDurationMillis,
                serde_json::json!(50_000_u64),
            ),
        ]),
        corrupt_fields([
            (
                RedbSettingKey::DefaultLeaseDurationMillis,
                serde_json::json!(60_000_u64),
            ),
            (
                RedbSettingKey::DefaultRetentionDurationMillis,
                serde_json::json!(30_000_u64),
            ),
        ]),
        corrupt_fields([
            (
                RedbSettingKey::MaxLeaseDurationMillis,
                serde_json::json!(10_000_u64),
            ),
            (
                RedbSettingKey::DefaultLeaseDurationMillis,
                serde_json::json!(20_000_u64),
            ),
        ]),
    ];

    Union::new(
        std::iter::once(bad_namespace)
            .chain(static_refusals.into_iter().map(|doc| Just(doc).boxed())),
    )
    .boxed()
}

fn arb_operational_bound_refusal_document() -> BoxedStrategy<serde_json::Value> {
    let deadline_low = (0_u64..MIN_CALL_DEADLINE_MILLIS)
        .prop_map(|ms| corrupt_field(RedbSettingKey::CallDeadlineMillis, serde_json::json!(ms)));
    let deadline_high = (MAX_CALL_DEADLINE_MILLIS.saturating_add(1)..=u64::MAX)
        .prop_map(|ms| corrupt_field(RedbSettingKey::CallDeadlineMillis, serde_json::json!(ms)));
    let scan_batch_low = Just(corrupt_field(
        RedbSettingKey::MaxScanBatchRecords,
        serde_json::json!(0_u64),
    ));
    let scan_batch_high = (u64::from(MAX_SCAN_BATCH_RECORDS).saturating_add(1)..=u64::MAX)
        .prop_map(|n| corrupt_field(RedbSettingKey::MaxScanBatchRecords, serde_json::json!(n)));

    prop_oneof![deadline_low, deadline_high, scan_batch_low, scan_batch_high].boxed()
}

/// Multi-sample seeded `proptest` strategy emitting malformed [`serde_json::Value`] settings documents covering every refusal arm of [`super::RedbSettingsAdmissionError`].
pub fn arb_malformed_redb_settings_json_document() -> BoxedStrategy<serde_json::Value> {
    Union::new([
        arb_non_object_document(),
        arb_too_many_keys_document(),
        arb_unknown_key_document(),
        arb_missing_required_document(),
        arb_invalid_field_type_document(),
        arb_array_too_long_document(),
        arb_duplicate_entry_document(),
        arb_declaration_refusal_document(),
        arb_operational_bound_refusal_document(),
    ])
    .boxed()
}
