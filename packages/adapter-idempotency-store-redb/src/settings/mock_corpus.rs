//! Persisted settings JSON regression fixtures and deterministic fuzz seed corpus builder for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, MAX_LEASE_DURATION_MILLIS,
    MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS, MIN_LEASE_DURATION_MILLIS,
    MIN_RETENTION_DURATION_MILLIS,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_OBJECT_KEYS, MIN_CALL_DEADLINE_MILLIS,
    MIN_SCAN_BATCH_RECORDS, RedbSettingKey,
};
use super::mock::{
    RedbSettingsJsonDocumentCorruptions, RedbSettingsJsonDocumentOverrides,
    build_redb_settings_json_document, invalidate_redb_settings_json_document,
};
use super::mock_proptest::{arb_valid_redb_settings_json_document, settings_proptest_config};
use super::mock_proptest_malformed::{
    arb_malformed_redb_settings_json_document, corrupt_field, corrupt_fields,
};

const FUZZ_CORPUS_SEED: u64 = 0x5E77_1D3B_F022_0001;
const FUZZ_CORPUS_GENERATED_SAMPLES: usize = 16;

fn seeded_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xA5, 0x5A, 0xC3, 0x3C, s0, s3, s5, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(settings_proptest_config(file!()), rng)
}

/// Persisted valid settings JSON regression fixtures replayed before new seeded generator runs.
#[must_use]
pub fn persisted_valid_redb_settings_regression_documents() -> Vec<(&'static str, serde_json::Value)>
{
    vec![
        (
            "valid-required-only-shipped-defaults",
            build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
                min_lease_duration_millis: Some(None),
                max_lease_duration_millis: Some(None),
                min_retention_duration_millis: Some(None),
                max_retention_duration_millis: Some(None),
                default_lease_duration_millis: Some(None),
                default_retention_duration_millis: Some(None),
                call_deadline_millis: Some(None),
                max_scan_batch_records: Some(None),
                ..Default::default()
            }),
        ),
        (
            "valid-all-explicit-shipped-defaults",
            build_redb_settings_json_document(Default::default()),
        ),
        (
            "valid-min-boundary-extrema",
            build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
                admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
                admitted_operations: Some(BTreeSet::from([
                    IdempotencyStoreOperationKind::CheckpointSagaRun,
                ])),
                min_lease_duration_millis: Some(Some(MIN_LEASE_DURATION_MILLIS)),
                max_lease_duration_millis: Some(Some(MIN_LEASE_DURATION_MILLIS)),
                min_retention_duration_millis: Some(Some(MIN_RETENTION_DURATION_MILLIS)),
                max_retention_duration_millis: Some(Some(MIN_RETENTION_DURATION_MILLIS)),
                default_lease_duration_millis: Some(Some(MIN_LEASE_DURATION_MILLIS)),
                default_retention_duration_millis: Some(Some(MIN_RETENTION_DURATION_MILLIS)),
                call_deadline_millis: Some(Some(MIN_CALL_DEADLINE_MILLIS)),
                max_scan_batch_records: Some(Some(MIN_SCAN_BATCH_RECORDS)),
                ..Default::default()
            }),
        ),
        (
            "valid-max-boundary-extrema",
            build_redb_settings_json_document(RedbSettingsJsonDocumentOverrides {
                admitted_tables: Some(IdempotencyRecordTableKind::ALL.into_iter().collect()),
                admitted_operations: Some(IdempotencyStoreOperationKind::ALL.into_iter().collect()),
                min_lease_duration_millis: Some(Some(MAX_LEASE_DURATION_MILLIS)),
                max_lease_duration_millis: Some(Some(MAX_LEASE_DURATION_MILLIS)),
                min_retention_duration_millis: Some(Some(MAX_RETENTION_DURATION_MILLIS)),
                max_retention_duration_millis: Some(Some(MAX_RETENTION_DURATION_MILLIS)),
                default_lease_duration_millis: Some(Some(MAX_LEASE_DURATION_MILLIS)),
                default_retention_duration_millis: Some(Some(MAX_RETENTION_DURATION_MILLIS)),
                call_deadline_millis: Some(Some(MAX_CALL_DEADLINE_MILLIS)),
                max_scan_batch_records: Some(Some(MAX_SCAN_BATCH_RECORDS)),
                ..Default::default()
            }),
        ),
    ]
}

/// Persisted malformed settings JSON regression fixtures covering every refusal arm, replayed ahead of new seeded generator runs.
#[must_use]
pub fn persisted_malformed_redb_settings_regression_documents()
-> Vec<(&'static str, serde_json::Value)> {
    let mut twelve_keys = BTreeMap::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        twelve_keys.insert(format!("k{idx}"), serde_json::json!(idx));
    }
    vec![
        (
            "malformed-root-null",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
        ),
        (
            "malformed-object-key-count-exceeds-max",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                extra_entries: twelve_keys,
                ..Default::default()
            }),
        ),
        (
            "malformed-unknown-setting-key",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                remove_keys: BTreeSet::from([RedbSettingKey::MaxScanBatchRecords
                    .name()
                    .to_owned()]),
                extra_entries: BTreeMap::from([("db_path".to_owned(), serde_json::json!("/tmp"))]),
                ..Default::default()
            }),
        ),
        (
            "malformed-missing-namespace",
            invalidate_redb_settings_json_document(RedbSettingsJsonDocumentCorruptions {
                remove_keys: BTreeSet::from([RedbSettingKey::Namespace.name().to_owned()]),
                ..Default::default()
            }),
        ),
        (
            "malformed-invalid-field-type-negative-deadline",
            corrupt_field(RedbSettingKey::CallDeadlineMillis, serde_json::json!(-5)),
        ),
        (
            "malformed-invalid-field-type-non-string-table-element",
            corrupt_field(RedbSettingKey::AdmittedTables, serde_json::json!([42])),
        ),
        (
            "malformed-array-length-exceeds-max-tables",
            corrupt_field(
                RedbSettingKey::AdmittedTables,
                serde_json::json!(["stage_leases_and_outcomes", "saga_runs", "saga_runs"]),
            ),
        ),
        (
            "malformed-duplicate-table-entry",
            corrupt_field(
                RedbSettingKey::AdmittedTables,
                serde_json::json!(["saga_runs", "saga_runs"]),
            ),
        ),
        (
            "malformed-duplicate-operation-entry",
            corrupt_field(
                RedbSettingKey::AdmittedOperations,
                serde_json::json!(["acquire_stage_lease", "acquire_stage_lease"]),
            ),
        ),
        (
            "malformed-declaration-table-operation-mismatch",
            corrupt_fields([
                (
                    RedbSettingKey::AdmittedTables,
                    serde_json::json!(["saga_runs"]),
                ),
                (
                    RedbSettingKey::AdmittedOperations,
                    serde_json::json!(["acquire_stage_lease"]),
                ),
            ]),
        ),
        (
            "malformed-call-deadline-out-of-bounds",
            corrupt_field(
                RedbSettingKey::CallDeadlineMillis,
                serde_json::json!(99_u64),
            ),
        ),
        (
            "malformed-scan-batch-exceeds-u16-max",
            corrupt_field(
                RedbSettingKey::MaxScanBatchRecords,
                serde_json::json!(70_000_u64),
            ),
        ),
    ]
}

/// Deterministic seed-corpus entry pairing a descriptive label, expected validity flag, and raw UTF-8 payload bytes for `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbSettingsFuzzSeedEntry {
    /// Descriptive label identifying the persisted regression or seeded sample.
    pub label: &'static str,
    /// `true` when `raw_bytes` encodes a valid settings document; `false` for malformed documents or raw key spellings.
    pub expected_valid: bool,
    /// Raw UTF-8 JSON document or setting-key spelling bytes consumed by `fuzz/fuzz_targets/settings.rs`.
    pub raw_bytes: Vec<u8>,
}

/// Deterministic fuzz seed corpus replaying persisted regression fixtures and seeded `proptest` valid/malformed samples into `fuzz/fuzz_targets/settings.rs`.
pub type RedbSettingsFuzzSeedCorpus = Vec<RedbSettingsFuzzSeedEntry>;

/// Builds the deterministic seed corpus seeding `fuzz/fuzz_targets/settings.rs` from persisted regression fixtures and [`arb_valid_redb_settings_json_document`] / [`arb_malformed_redb_settings_json_document`].
#[must_use]
pub fn build_redb_settings_fuzz_seed_corpus() -> RedbSettingsFuzzSeedCorpus {
    let mut corpus = Vec::new();

    for (label, document) in persisted_valid_redb_settings_regression_documents() {
        corpus.push(RedbSettingsFuzzSeedEntry {
            label,
            expected_valid: true,
            raw_bytes: serde_json::to_vec(&document)
                .expect("persisted valid settings JSON document serializes"),
        });
    }
    for (label, document) in persisted_malformed_redb_settings_regression_documents() {
        corpus.push(RedbSettingsFuzzSeedEntry {
            label,
            expected_valid: false,
            raw_bytes: serde_json::to_vec(&document)
                .expect("persisted malformed settings JSON document serializes"),
        });
    }

    let mut runner = seeded_runner(FUZZ_CORPUS_SEED);
    let valid_strategy = arb_valid_redb_settings_json_document();
    let malformed_strategy = arb_malformed_redb_settings_json_document();
    for _ in 0..FUZZ_CORPUS_GENERATED_SAMPLES {
        let valid_doc = valid_strategy
            .new_tree(&mut runner)
            .expect("valid settings JSON strategy produces a value tree")
            .current();
        corpus.push(RedbSettingsFuzzSeedEntry {
            label: "seeded-valid-settings-json",
            expected_valid: true,
            raw_bytes: serde_json::to_vec(&valid_doc)
                .expect("seeded valid settings JSON document serializes"),
        });
        let malformed_doc = malformed_strategy
            .new_tree(&mut runner)
            .expect("malformed settings JSON strategy produces a value tree")
            .current();
        corpus.push(RedbSettingsFuzzSeedEntry {
            label: "seeded-malformed-settings-json",
            expected_valid: false,
            raw_bytes: serde_json::to_vec(&malformed_doc)
                .expect("seeded malformed settings JSON document serializes"),
        });
    }

    corpus
}
