//! Deterministic seeded `proptest` valid and shrinking malformed settings JSON generators and fuzz seed corpus builder for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use storage_port::declaration::StorageRootIdentifier;

use super::interface::{
    DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS, MAX_DATABASE_PATH_BYTES,
    MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettingKey,
};
use super::mock::{
    DEFAULT_DATABASE_PATH, build_settings_json, persisted_redb_storage_settings_regression_cases,
};

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const FUZZ_CORPUS_SEED: u64 = 0x5E77_570B_F022_0013;
const FUZZ_CORPUS_GENERATED_SAMPLES: usize = 16;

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

fn arb_valid_scoped_store_roots() -> BoxedStrategy<BTreeSet<StorageRootIdentifier>> {
    collection::btree_set(
        sample::select(StorageRootIdentifier::ALL.to_vec()),
        1..=StorageRootIdentifier::ALL.len(),
    )
    .boxed()
}

fn arb_valid_database_path() -> BoxedStrategy<String> {
    let segment = "[a-zA-Z0-9_-]{1,12}";
    let multi_segment = collection::vec(segment, 1..=4).prop_map(|mut parts| {
        if let Some(last) = parts.last_mut() {
            last.push_str(".redb");
        }
        parts.join("/")
    });
    prop_oneof![
        Just(DEFAULT_DATABASE_PATH.to_owned()),
        Just("storage.redb".to_owned()),
        Just("data/v1..v2/store.redb".to_owned()),
        Just("a".repeat(MAX_DATABASE_PATH_BYTES)),
        multi_segment,
    ]
    .boxed()
}

fn arb_valid_cache_size_bytes() -> BoxedStrategy<Option<u64>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_REDB_CACHE_SIZE_BYTES)),
        Just(Some(DEFAULT_REDB_CACHE_SIZE_BYTES)),
        Just(Some(MAX_REDB_CACHE_SIZE_BYTES)),
        (MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES).prop_map(Some),
    ]
    .boxed()
}

fn arb_valid_call_deadline_millis() -> BoxedStrategy<Option<u64>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_REDB_CALL_DEADLINE_MILLIS)),
        Just(Some(DEFAULT_REDB_CALL_DEADLINE_MILLIS)),
        Just(Some(MAX_REDB_CALL_DEADLINE_MILLIS)),
        (MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS).prop_map(Some),
    ]
    .boxed()
}

/// Deterministic seeded `proptest` generator emitting valid untrusted [`serde_json::Value`] settings documents across all root subsets, valid paths, explicit bounds, and omitted defaults.
pub fn arb_valid_redb_storage_settings_json() -> BoxedStrategy<serde_json::Value> {
    (
        arb_valid_scoped_store_roots(),
        arb_valid_database_path(),
        arb_valid_cache_size_bytes(),
        arb_valid_call_deadline_millis(),
    )
        .prop_map(|(roots, path, cache, deadline)| {
            build_settings_json(&roots, &path, cache, deadline)
        })
        .boxed()
}

fn arb_malformed_non_object() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        Just(serde_json::Value::Bool(true)),
        Just(serde_json::Value::Number(42_u64.into())),
        Just(serde_json::Value::String("not-an-object".to_owned())),
        Just(serde_json::json!(["job_store"])),
    ]
    .boxed()
}

fn arb_malformed_oversized_document() -> BoxedStrategy<serde_json::Value> {
    (0_usize..=64_usize)
        .prop_map(|extra| {
            let padding = "x".repeat(MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(extra));
            serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": padding,
            })
        })
        .boxed()
}

fn arb_malformed_unknown_key() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just("unknown_setting".to_owned()),
        Just("journal_mode".to_owned()),
        Just("SCOPED_STORE_ROOTS".to_owned()),
        "[a-z]{3,8}_extra".prop_map(|key| key),
    ]
    .prop_map(|unknown_key| {
        let mut map = serde_json::Map::new();
        map.insert(
            RedbStorageSettingKey::ScopedStoreRoots.name().to_owned(),
            serde_json::json!(["job_store"]),
        );
        map.insert(
            RedbStorageSettingKey::DatabasePath.name().to_owned(),
            serde_json::json!(DEFAULT_DATABASE_PATH),
        );
        map.insert(unknown_key, serde_json::json!(true));
        serde_json::Value::Object(map)
    })
    .boxed()
}

fn arb_malformed_missing_required() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::json!({ "database_path": DEFAULT_DATABASE_PATH })),
        Just(serde_json::json!({ "scoped_store_roots": ["job_store"] })),
        Just(serde_json::json!({})),
    ]
    .boxed()
}

fn arb_malformed_wrong_field_type() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::json!({
            "scoped_store_roots": "job_store",
            "database_path": DEFAULT_DATABASE_PATH,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": [123],
            "database_path": DEFAULT_DATABASE_PATH,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": 999,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "cache_size_bytes": -1,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "cache_size_bytes": "16777216",
        })),
        Just(serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "call_deadline_millis": 12.5,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "call_deadline_millis": false,
        })),
    ]
    .boxed()
}

fn arb_malformed_scoped_store_roots() -> BoxedStrategy<serde_json::Value> {
    let duplicate = sample::select(StorageRootIdentifier::ALL.to_vec()).prop_map(|root| {
        serde_json::json!({
            "scoped_store_roots": [root.name(), root.name()],
            "database_path": DEFAULT_DATABASE_PATH,
        })
    });
    let unrecognized = prop_oneof![
        Just("unknown_root".to_owned()),
        Just("JOB_STORE".to_owned()),
        Just(String::new()),
    ]
    .prop_map(|bad_root| {
        serde_json::json!({
            "scoped_store_roots": [bad_root],
            "database_path": DEFAULT_DATABASE_PATH,
        })
    });
    prop_oneof![
        Just(serde_json::json!({
            "scoped_store_roots": [],
            "database_path": DEFAULT_DATABASE_PATH,
        })),
        Just(serde_json::json!({
            "scoped_store_roots": [
                "configuration",
                "plaintext_cas",
                "owned_ciphertext",
                "job_store",
                "logs_and_metrics",
                "temporary",
                "configuration"
            ],
            "database_path": DEFAULT_DATABASE_PATH,
        })),
        duplicate,
        unrecognized,
    ]
    .boxed()
}

fn arb_malformed_database_path() -> BoxedStrategy<serde_json::Value> {
    let oversized = (1_usize..=32_usize)
        .prop_map(|over| "d".repeat(MAX_DATABASE_PATH_BYTES.saturating_add(over)));
    let control = prop_oneof![
        Just("var/lib/\0db.redb".to_owned()),
        Just("var/lib/\ndb.redb".to_owned()),
        Just("var/lib/\tdb.redb".to_owned()),
        Just("var/lib/\x7fdb.redb".to_owned()),
    ];
    let traversal = prop_oneof![
        Just("..".to_owned()),
        Just("../storage.redb".to_owned()),
        Just("var/../storage.redb".to_owned()),
        Just("var\\..\\storage.redb".to_owned()),
    ];
    let trailing_sep = prop_oneof![
        Just("var/lib/".to_owned()),
        Just("var\\lib\\".to_owned()),
        Just("/".to_owned()),
    ];
    prop_oneof![
        Just(String::new()),
        oversized,
        control,
        traversal,
        trailing_sep,
    ]
    .prop_map(|bad_path| {
        serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": bad_path,
        })
    })
    .boxed()
}

fn arb_malformed_numeric_bounds() -> BoxedStrategy<serde_json::Value> {
    let low_cache = (0_u64..MIN_REDB_CACHE_SIZE_BYTES).prop_map(|cache| {
        serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "cache_size_bytes": cache,
        })
    });
    let high_cache = (MAX_REDB_CACHE_SIZE_BYTES.saturating_add(1)
        ..=MAX_REDB_CACHE_SIZE_BYTES.saturating_add(1_048_576))
        .prop_map(|cache| {
            serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
                "cache_size_bytes": cache,
            })
        });
    let low_deadline = (0_u64..MIN_REDB_CALL_DEADLINE_MILLIS).prop_map(|deadline| {
        serde_json::json!({
            "scoped_store_roots": ["job_store"],
            "database_path": DEFAULT_DATABASE_PATH,
            "call_deadline_millis": deadline,
        })
    });
    let high_deadline = (MAX_REDB_CALL_DEADLINE_MILLIS.saturating_add(1)
        ..=MAX_REDB_CALL_DEADLINE_MILLIS.saturating_add(60_000))
        .prop_map(|deadline| {
            serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
                "call_deadline_millis": deadline,
            })
        });
    prop_oneof![low_cache, high_cache, low_deadline, high_deadline].boxed()
}

/// Shrinking malformed-settings `proptest` generator covering every refusal arm of [`super::admit_redb_storage_settings`].
pub fn arb_malformed_redb_storage_settings_json() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        arb_malformed_oversized_document(),
        arb_malformed_non_object(),
        arb_malformed_unknown_key(),
        arb_malformed_missing_required(),
        arb_malformed_wrong_field_type(),
        arb_malformed_scoped_store_roots(),
        arb_malformed_database_path(),
        arb_malformed_numeric_bounds(),
    ]
    .boxed()
}

/// Deterministic fuzz seed corpus entry pairing a label, expected validity flag, and raw UTF-8 JSON bytes for `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbStorageSettingsFuzzSeedEntry {
    /// Descriptive label for the seed entry.
    pub label: &'static str,
    /// `true` when `raw_bytes` encodes a valid settings document; `false` when malformed.
    pub expected_valid: bool,
    /// Raw UTF-8 serialized JSON payload bytes.
    pub raw_bytes: Vec<u8>,
}

/// Deterministic fuzz seed corpus consumed by `fuzz/fuzz_targets/settings.rs`.
pub type RedbStorageSettingsFuzzSeedCorpus = Vec<RedbStorageSettingsFuzzSeedEntry>;

fn seeded_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xA5, 0x5A, 0xC3, 0x3C, s0, s3, s5, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(settings_proptest_config(file!()), rng)
}

/// Builds the deterministic seed corpus seeding `fuzz/fuzz_targets/settings.rs` from persisted regression fixtures, [`arb_valid_redb_storage_settings_json`], and [`arb_malformed_redb_storage_settings_json`].
#[must_use]
pub fn build_redb_storage_settings_fuzz_seed_corpus() -> RedbStorageSettingsFuzzSeedCorpus {
    let mut corpus = Vec::new();
    for case in persisted_redb_storage_settings_regression_cases() {
        corpus.push(RedbStorageSettingsFuzzSeedEntry {
            label: case.label,
            expected_valid: case.expected_valid,
            raw_bytes: serde_json::to_vec(&case.payload)
                .expect("persisted regression settings JSON serializes"),
        });
    }

    let mut runner = seeded_runner(FUZZ_CORPUS_SEED);
    let valid_strategy = arb_valid_redb_storage_settings_json();
    let malformed_strategy = arb_malformed_redb_storage_settings_json();
    for _ in 0..FUZZ_CORPUS_GENERATED_SAMPLES {
        let valid_doc = valid_strategy
            .new_tree(&mut runner)
            .expect("valid settings JSON strategy yields a value tree")
            .current();
        corpus.push(RedbStorageSettingsFuzzSeedEntry {
            label: "seeded-valid-settings-json",
            expected_valid: true,
            raw_bytes: serde_json::to_vec(&valid_doc).expect("valid settings JSON serializes"),
        });
        let malformed_doc = malformed_strategy
            .new_tree(&mut runner)
            .expect("malformed settings JSON strategy yields a value tree")
            .current();
        corpus.push(RedbStorageSettingsFuzzSeedEntry {
            label: "seeded-malformed-settings-json",
            expected_valid: false,
            raw_bytes: serde_json::to_vec(&malformed_doc)
                .expect("malformed settings JSON serializes"),
        });
    }

    corpus
}
