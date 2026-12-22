//! Seeded shrinking `proptest` valid/malformed settings document strategies and deterministic fuzz seed corpus builder for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use filesystem_port::declaration::{
    FilesystemHolderScope, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MIN_ATOMIC_WRITE_MAX_BYTES, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::sample::select;
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::admit_os_filesystem_settings;
use super::interface::{
    DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_FILESYSTEM_MAX_IO_BYTES,
    MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH, MAX_ROOT_DIRECTORY_BYTE_LENGTH,
    MAX_SETTINGS_FUZZ_INPUT_BYTES, MAX_SETTINGS_KEY_BYTE_LENGTH,
    OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettings, OsFilesystemSettingsField,
};
use super::mock::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    HOST_BARE_ROOT_DIRECTORY, OsFilesystemSettingsCorruptions,
    build_admit_os_filesystem_settings_deps, build_admit_os_filesystem_settings_params,
    host_absolute_path_from_segments, invalidate_os_filesystem_settings,
};

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const FUZZ_CORPUS_SEED: u64 = 0xAF05_F577_1465_0001;
const FUZZ_CORPUS_VALID_SAMPLES: usize = 8;
const FUZZ_CORPUS_MALFORMED_SAMPLES: usize = 16;

#[cfg(test)]
pub(super) fn settings_proptest_config(source_file: &'static str) -> Config {
    Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(source_file),
        ..Config::default()
    }
}

fn seeded_runner(seed: u64) -> TestRunner {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = seed.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0xA5, 0x5A, 0xC3, 0x3C, s0, s3, s5, s7,
    ];
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            PERSISTED_REGRESSION_DIRECTORY,
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    TestRunner::new_with_rng(config, rng)
}

fn arb_valid_segment() -> BoxedStrategy<String> {
    let alphabet = [
        'a', 'b', 'c', 'd', 'e', 'f', '0', '1', '2', '3', '9', '-', '_',
    ];
    collection::vec(select(alphabet.to_vec()), 1..=24)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .boxed()
}

fn arb_valid_root_directory() -> BoxedStrategy<String> {
    let generated = collection::vec(arb_valid_segment(), 1..=4).prop_map(|segments| {
        let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
        host_absolute_path_from_segments(&refs)
    });
    let max_segment = Just(host_absolute_path_from_segments(&[
        &"a".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH)
    ]));
    let single_char_segment = Just(host_absolute_path_from_segments(&["s"]));
    Union::new([
        generated.boxed(),
        max_segment.boxed(),
        single_char_segment.boxed(),
    ])
    .boxed()
}

fn arb_valid_call_deadline() -> BoxedStrategy<Option<u64>> {
    Union::new([
        Just(None).boxed(),
        Just(Some(MIN_FILESYSTEM_CALL_DEADLINE_MILLIS)).boxed(),
        Just(Some(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS)).boxed(),
        Just(Some(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS)).boxed(),
        (MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS)
            .prop_map(Some)
            .boxed(),
    ])
    .boxed()
}

fn arb_valid_max_io_bytes() -> BoxedStrategy<Option<u64>> {
    Union::new([
        Just(None).boxed(),
        Just(Some(MIN_ATOMIC_WRITE_MAX_BYTES)).boxed(),
        Just(Some(DEFAULT_FILESYSTEM_MAX_IO_BYTES)).boxed(),
        Just(Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES)).boxed(),
        (MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES)
            .prop_map(Some)
            .boxed(),
    ])
    .boxed()
}

/// Shrinking `proptest` strategy emitting valid [`serde_json::Value`] configuration documents spanning every [`FilesystemHolderScope::ALL`] variant, default-versus-explicit optional fields, boundary extremes, and interior ranges.
pub fn arb_os_filesystem_settings_document() -> BoxedStrategy<serde_json::Value> {
    (
        select(FilesystemHolderScope::ALL.to_vec()),
        arb_valid_root_directory(),
        arb_valid_call_deadline(),
        arb_valid_max_io_bytes(),
    )
        .prop_map(
            |(holder_scope, root_directory, call_deadline_millis, max_io_bytes)| {
                let mut map = serde_json::Map::new();
                map.insert(
                    String::from(OsFilesystemSettingsField::SchemaVersion.name()),
                    serde_json::Value::Number(
                        u64::from(OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION).into(),
                    ),
                );
                map.insert(
                    String::from(OsFilesystemSettingsField::HolderScope.name()),
                    serde_json::Value::String(String::from(holder_scope.name())),
                );
                map.insert(
                    String::from(OsFilesystemSettingsField::RootDirectory.name()),
                    serde_json::Value::String(root_directory),
                );
                if let Some(millis) = call_deadline_millis {
                    map.insert(
                        String::from(OsFilesystemSettingsField::CallDeadlineMillis.name()),
                        serde_json::Value::Number(millis.into()),
                    );
                }
                if let Some(bytes) = max_io_bytes {
                    map.insert(
                        String::from(OsFilesystemSettingsField::MaxIoBytes.name()),
                        serde_json::Value::Number(bytes.into()),
                    );
                }
                serde_json::Value::Object(map)
            },
        )
        .boxed()
}

/// Shrinking `proptest` strategy emitting validated [`OsFilesystemSettings`] instances admitted through [`admit_os_filesystem_settings`].
pub fn arb_os_filesystem_settings() -> BoxedStrategy<OsFilesystemSettings> {
    arb_os_filesystem_settings_document()
        .prop_map(|document| {
            let deps = build_admit_os_filesystem_settings_deps(
                AdmitOsFilesystemSettingsDepsOverrides::default(),
            );
            let params = build_admit_os_filesystem_settings_params(
                AdmitOsFilesystemSettingsParamsOverrides::default(),
            );
            admit_os_filesystem_settings(&deps, params, document)
                .expect("arb_os_filesystem_settings_document emits only admissible documents")
        })
        .boxed()
}

fn arb_non_object_document() -> BoxedStrategy<serde_json::Value> {
    Union::new([
        Just(serde_json::Value::Null).boxed(),
        any::<bool>().prop_map(serde_json::Value::Bool).boxed(),
        any::<i64>()
            .prop_map(|n| serde_json::Value::Number(n.into()))
            .boxed(),
        Just(serde_json::Value::String(String::from("settings"))).boxed(),
        Just(serde_json::Value::Array(Vec::new())).boxed(),
    ])
    .prop_map(|doc| {
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            replacement_document: Some(doc),
            ..Default::default()
        })
    })
    .boxed()
}

fn arb_field_name_or_missing_refusal() -> BoxedStrategy<serde_json::Value> {
    let oversized_key =
        (MAX_SETTINGS_KEY_BYTE_LENGTH.saturating_add(1)..=96_usize).prop_map(|len| {
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                extra_fields: BTreeMap::from([("k".repeat(len), serde_json::Value::Bool(true))]),
                ..Default::default()
            })
        });
    let unknown_key = select(vec![
        String::new(),
        String::from("unknown_field"),
        String::from("SCHEMA_VERSION"),
        String::from("staging_temp_directory"),
    ])
    .prop_map(|key| {
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            extra_fields: BTreeMap::from([(key, serde_json::Value::Null)]),
            ..Default::default()
        })
    });
    let missing_required = select(vec![
        OsFilesystemSettingsField::SchemaVersion,
        OsFilesystemSettingsField::HolderScope,
        OsFilesystemSettingsField::RootDirectory,
    ])
    .prop_map(|field| {
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            omit_fields: BTreeSet::from([field]),
            ..Default::default()
        })
    });
    Union::new([
        oversized_key.boxed(),
        unknown_key.boxed(),
        missing_required.boxed(),
    ])
    .boxed()
}

fn corrupt_field(field: OsFilesystemSettingsField, value: serde_json::Value) -> serde_json::Value {
    let corruptions = match field {
        OsFilesystemSettingsField::SchemaVersion => OsFilesystemSettingsCorruptions {
            schema_version: Some(value),
            ..Default::default()
        },
        OsFilesystemSettingsField::HolderScope => OsFilesystemSettingsCorruptions {
            holder_scope: Some(value),
            ..Default::default()
        },
        OsFilesystemSettingsField::RootDirectory => OsFilesystemSettingsCorruptions {
            root_directory: Some(value),
            ..Default::default()
        },
        OsFilesystemSettingsField::CallDeadlineMillis => OsFilesystemSettingsCorruptions {
            call_deadline_millis: Some(value),
            ..Default::default()
        },
        OsFilesystemSettingsField::MaxIoBytes => OsFilesystemSettingsCorruptions {
            max_io_bytes: Some(value),
            ..Default::default()
        },
    };
    invalidate_os_filesystem_settings(corruptions)
}

fn arb_corrupt_field(
    field: OsFilesystemSettingsField,
    values: Vec<serde_json::Value>,
) -> BoxedStrategy<serde_json::Value> {
    select(values)
        .prop_map(move |value| corrupt_field(field, value))
        .boxed()
}

fn arb_schema_and_scope_refusal() -> BoxedStrategy<serde_json::Value> {
    let wrong_schema_kind = arb_corrupt_field(
        OsFilesystemSettingsField::SchemaVersion,
        vec![
            serde_json::Value::Null,
            serde_json::Value::Bool(true),
            serde_json::Value::String(String::from("1")),
            serde_json::Value::Array(Vec::new()),
            serde_json::Value::Object(serde_json::Map::new()),
        ],
    );
    let bad_schema_int = arb_corrupt_field(
        OsFilesystemSettingsField::SchemaVersion,
        vec![
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(u64::from(u32::MAX).saturating_add(1)),
        ],
    );
    let unsupported_schema =
        Union::new([Just(0_u32).boxed(), (2_u32..=16_u32).boxed()]).prop_map(|version| {
            corrupt_field(
                OsFilesystemSettingsField::SchemaVersion,
                serde_json::Value::Number(u64::from(version).into()),
            )
        });
    let wrong_scope_kind = arb_corrupt_field(
        OsFilesystemSettingsField::HolderScope,
        vec![
            serde_json::Value::Null,
            serde_json::Value::Bool(false),
            serde_json::json!(1),
        ],
    );
    let oversized_scope = (MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH.saturating_add(1)..=96_usize)
        .prop_map(|len| {
            corrupt_field(
                OsFilesystemSettingsField::HolderScope,
                serde_json::Value::String("s".repeat(len)),
            )
        });
    let unknown_scope = arb_corrupt_field(
        OsFilesystemSettingsField::HolderScope,
        vec![
            serde_json::Value::String(String::new()),
            serde_json::Value::String(String::from("unknown_scope")),
            serde_json::Value::String(String::from("PlaintextCasStore")),
        ],
    );
    Union::new([
        wrong_schema_kind,
        bad_schema_int,
        unsupported_schema.boxed(),
        wrong_scope_kind,
        oversized_scope.boxed(),
        unknown_scope,
    ])
    .boxed()
}

fn arb_root_directory_refusal() -> BoxedStrategy<serde_json::Value> {
    let wrong_kind = arb_corrupt_field(
        OsFilesystemSettingsField::RootDirectory,
        vec![
            serde_json::Value::Null,
            serde_json::Value::Bool(true),
            serde_json::json!(42),
        ],
    );

    let too_long_path = format!(
        "{}/{}",
        host_absolute_path_from_segments(&["long"]),
        "a".repeat(MAX_ROOT_DIRECTORY_BYTE_LENGTH)
    );
    let seg_too_long_path = host_absolute_path_from_segments(&[
        &"b".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH.saturating_add(1))
    ]);
    let dot_path = host_absolute_path_from_segments(&["store", ".", "data"]);
    let dotdot_path = host_absolute_path_from_segments(&["store", "..", "escape"]);
    let control_nul = format!("{}\0tail", host_absolute_path_from_segments(&["store"]));
    let control_lf = format!("{}\ntail", host_absolute_path_from_segments(&["store"]));

    let invalid_strings = arb_corrupt_field(
        OsFilesystemSettingsField::RootDirectory,
        vec![
            serde_json::Value::String(String::new()),
            serde_json::Value::String(too_long_path),
            serde_json::Value::String(control_nul),
            serde_json::Value::String(control_lf),
            serde_json::Value::String(String::from("relative/store")),
            serde_json::Value::String(dot_path),
            serde_json::Value::String(dotdot_path),
            serde_json::Value::String(String::from(HOST_BARE_ROOT_DIRECTORY)),
            serde_json::Value::String(seg_too_long_path),
        ],
    );

    Union::new([wrong_kind, invalid_strings]).boxed()
}

fn arb_operational_bounds_refusal() -> BoxedStrategy<serde_json::Value> {
    let bad_deadline_kind = arb_corrupt_field(
        OsFilesystemSettingsField::CallDeadlineMillis,
        vec![
            serde_json::Value::Null,
            serde_json::Value::Bool(true),
            serde_json::Value::String(String::from("30000")),
        ],
    );
    let bad_deadline_int = arb_corrupt_field(
        OsFilesystemSettingsField::CallDeadlineMillis,
        vec![serde_json::json!(-5), serde_json::json!(10.5)],
    );
    let oob_deadline = Union::new([
        Just(0_u64).boxed(),
        (MAX_FILESYSTEM_CALL_DEADLINE_MILLIS.saturating_add(1)
            ..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS.saturating_add(60_000))
            .boxed(),
    ])
    .prop_map(|millis| {
        corrupt_field(
            OsFilesystemSettingsField::CallDeadlineMillis,
            serde_json::Value::Number(millis.into()),
        )
    });
    let bad_max_io_kind = arb_corrupt_field(
        OsFilesystemSettingsField::MaxIoBytes,
        vec![
            serde_json::Value::Null,
            serde_json::Value::Bool(false),
            serde_json::Value::String(String::from("1024")),
        ],
    );
    let bad_max_io_int = arb_corrupt_field(
        OsFilesystemSettingsField::MaxIoBytes,
        vec![serde_json::json!(-1), serde_json::json!(64.25)],
    );
    let oob_max_io = Union::new([
        Just(0_u64).boxed(),
        (MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1)
            ..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1_048_576))
            .boxed(),
    ])
    .prop_map(|bytes| {
        corrupt_field(
            OsFilesystemSettingsField::MaxIoBytes,
            serde_json::Value::Number(bytes.into()),
        )
    });

    Union::new([
        bad_deadline_kind,
        bad_deadline_int,
        oob_deadline.boxed(),
        bad_max_io_kind,
        bad_max_io_int,
        oob_max_io.boxed(),
    ])
    .boxed()
}

/// Shrinking `proptest` strategy emitting malformed [`serde_json::Value`] settings documents covering every [`super::OsFilesystemSettingsError`] refusal class.
pub fn arb_malformed_os_filesystem_settings_document() -> BoxedStrategy<serde_json::Value> {
    Union::new([
        arb_non_object_document(),
        arb_field_name_or_missing_refusal(),
        arb_schema_and_scope_refusal(),
        arb_root_directory_refusal(),
        arb_operational_bounds_refusal(),
    ])
    .boxed()
}

fn push_strategy_samples(
    corpus: &mut Vec<Vec<u8>>,
    runner: &mut TestRunner,
    strategy: &BoxedStrategy<serde_json::Value>,
    count: usize,
) {
    for _ in 0..count {
        let doc = strategy
            .new_tree(runner)
            .expect("settings strategy produces a value tree")
            .current();
        corpus.push(serde_json::to_vec(&doc).expect("generated settings JSON serializes"));
    }
}

/// Builds a deterministic corpus of raw fuzz input byte vectors covering valid documents across all [`FilesystemHolderScope::ALL`] variants, every [`super::OsFilesystemSettingsError`] refusal class, invalid JSON/UTF-8 payloads, oversized inputs, and seeded generator samples.
#[must_use]
pub fn malformed_os_filesystem_settings_seed_corpus() -> Vec<Vec<u8>> {
    use OsFilesystemSettingsField as Field;

    let mut corpus: Vec<Vec<u8>> = Vec::new();
    for scope in FilesystemHolderScope::ALL {
        let doc = serde_json::json!({
            "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            "holder_scope": scope.name(),
            "root_directory": host_absolute_path_from_segments(&["chaintorrent", scope.name()]),
        });
        corpus.push(serde_json::to_vec(&doc).expect("valid defaults settings JSON serializes"));
    }

    let explicit_docs = [
        serde_json::json!({
            "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            "holder_scope": FilesystemHolderScope::CustodyKeyringStore.name(),
            "root_directory": host_absolute_path_from_segments(&["chaintorrent", "min"]),
            "call_deadline_millis": MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            "max_io_bytes": MIN_ATOMIC_WRITE_MAX_BYTES,
        }),
        serde_json::json!({
            "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            "holder_scope": FilesystemHolderScope::PackageManagerConfigScope.name(),
            "root_directory": host_absolute_path_from_segments(&["chaintorrent", "max"]),
            "call_deadline_millis": MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            "max_io_bytes": MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        }),
    ];
    for doc in explicit_docs {
        corpus.push(serde_json::to_vec(&doc).expect("explicit settings JSON serializes"));
    }

    let structural_refusals = [
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            replacement_document: Some(serde_json::Value::Null),
            ..Default::default()
        }),
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            replacement_document: Some(serde_json::Value::Array(Vec::new())),
            ..Default::default()
        }),
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            extra_fields: BTreeMap::from([(
                "x".repeat(MAX_SETTINGS_KEY_BYTE_LENGTH.saturating_add(1)),
                serde_json::Value::Bool(true),
            )]),
            ..Default::default()
        }),
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions::default()),
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            omit_fields: BTreeSet::from([Field::SchemaVersion]),
            ..Default::default()
        }),
    ];
    for doc in structural_refusals {
        corpus.push(serde_json::to_vec(&doc).expect("structural refusal JSON serializes"));
    }

    let field_refusals = [
        (Field::SchemaVersion, serde_json::json!("1")),
        (Field::SchemaVersion, serde_json::json!(-1)),
        (Field::SchemaVersion, serde_json::json!(2)),
        (
            Field::HolderScope,
            serde_json::Value::String(
                "s".repeat(MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH.saturating_add(1)),
            ),
        ),
        (Field::HolderScope, serde_json::json!("unknown_scope")),
        (Field::RootDirectory, serde_json::json!("")),
        (
            Field::RootDirectory,
            serde_json::Value::String(format!(
                "{}/{}",
                host_absolute_path_from_segments(&["store"]),
                "a".repeat(MAX_ROOT_DIRECTORY_BYTE_LENGTH)
            )),
        ),
        (
            Field::RootDirectory,
            serde_json::Value::String(format!(
                "{}\0bad",
                host_absolute_path_from_segments(&["store"])
            )),
        ),
        (Field::RootDirectory, serde_json::json!("relative/dir")),
        (
            Field::RootDirectory,
            serde_json::Value::String(host_absolute_path_from_segments(&["store", "..", "escape"])),
        ),
        (
            Field::RootDirectory,
            serde_json::json!(HOST_BARE_ROOT_DIRECTORY),
        ),
        (
            Field::RootDirectory,
            serde_json::Value::String(host_absolute_path_from_segments(&[
                &"s".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH.saturating_add(1))
            ])),
        ),
        (Field::CallDeadlineMillis, serde_json::json!(0)),
        (Field::MaxIoBytes, serde_json::json!(0)),
    ];
    for (field, value) in field_refusals {
        let doc = corrupt_field(field, value);
        corpus.push(serde_json::to_vec(&doc).expect("field refusal fixture JSON serializes"));
    }

    corpus.push(Vec::new());
    corpus.push(b"{".to_vec());
    corpus.push(vec![0xFF_u8, 0xFE_u8, 0x00_u8]);
    corpus.push(vec![b' '; MAX_SETTINGS_FUZZ_INPUT_BYTES.saturating_add(1)]);

    let mut runner = seeded_runner(FUZZ_CORPUS_SEED);
    push_strategy_samples(
        &mut corpus,
        &mut runner,
        &arb_os_filesystem_settings_document(),
        FUZZ_CORPUS_VALID_SAMPLES,
    );
    push_strategy_samples(
        &mut corpus,
        &mut runner,
        &arb_malformed_os_filesystem_settings_document(),
        FUZZ_CORPUS_MALFORMED_SAMPLES,
    );

    corpus
}
