//! Shrinking `proptest` valid/malformed settings strategies configured with [`FileFailurePersistence`] regression replay and deterministic fuzz seed-corpus builder for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    AdmitOsEntropySettingsParams, OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
    OsEntropyJsonValueKind,
};
use super::mock::{
    AdmitOsEntropySettingsParamsOverrides, DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
    DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH, OsEntropySettingsDocumentCorruptions,
    build_admit_os_entropy_settings_params, build_valid_os_entropy_settings_json,
    invalidate_os_entropy_settings_document,
};

const PERSISTED_REGRESSION_DIRECTORY: &str = "proptest-regressions";
const FUZZ_CORPUS_SEED: u64 = 0xAE05_E771_465F_0001;
const FUZZ_CORPUS_GENERATED_SAMPLES: usize = 8;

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
    TestRunner::new_with_rng(settings_proptest_config(file!()), rng)
}

/// Shrinking `proptest` strategy emitting valid [`AdmitOsEntropySettingsParams`] intervals inside `1..=4096`.
pub fn arb_valid_os_entropy_settings_params() -> BoxedStrategy<AdmitOsEntropySettingsParams> {
    let boundaries = Union::new([
        Just((
            OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
            OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
        )),
        Just((
            OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
        )),
        Just((
            OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
            OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
        )),
    ]);
    let interior = (OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH)
        .prop_flat_map(|min_draw_byte_length| {
            (min_draw_byte_length..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH)
                .prop_map(move |max_draw_byte_length| (min_draw_byte_length, max_draw_byte_length))
        });
    Union::new([boundaries.boxed(), interior.boxed()])
        .prop_map(|(min_draw_byte_length, max_draw_byte_length)| {
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(min_draw_byte_length),
                max_draw_byte_length: Some(max_draw_byte_length),
            })
        })
        .boxed()
}

/// Shrinking `proptest` strategy emitting invalid [`AdmitOsEntropySettingsParams`] intervals covering zero minimum, ceiling breach, and inverted bounds.
pub fn arb_invalid_os_entropy_settings_params() -> BoxedStrategy<AdmitOsEntropySettingsParams> {
    let zero_minimum = (0_usize..=8192_usize).prop_map(|max_draw_byte_length| {
        build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
            min_draw_byte_length: Some(0),
            max_draw_byte_length: Some(max_draw_byte_length),
        })
    });
    let exceeds_ceiling = (
        OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=8192_usize,
        OS_ENTROPY_MAX_DRAW_BYTE_LENGTH.saturating_add(1)..=65_535_usize,
    )
        .prop_map(|(min_draw_byte_length, max_draw_byte_length)| {
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(min_draw_byte_length),
                max_draw_byte_length: Some(max_draw_byte_length),
            })
        });
    let inverted = (OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..OS_ENTROPY_MAX_DRAW_BYTE_LENGTH)
        .prop_flat_map(|max_draw_byte_length| {
            (max_draw_byte_length.saturating_add(1)..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH).prop_map(
                move |min_draw_byte_length| {
                    build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                        min_draw_byte_length: Some(min_draw_byte_length),
                        max_draw_byte_length: Some(max_draw_byte_length),
                    })
                },
            )
        });
    Union::new([
        zero_minimum.boxed(),
        exceeds_ceiling.boxed(),
        inverted.boxed(),
    ])
    .boxed()
}

fn arb_short_string() -> BoxedStrategy<String> {
    collection::vec(any::<char>(), 0..=24)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .boxed()
}

fn arb_leaf_json_value() -> BoxedStrategy<serde_json::Value> {
    Union::new([
        Just(serde_json::Value::Null).boxed(),
        any::<bool>().prop_map(serde_json::Value::Bool).boxed(),
        any::<i64>()
            .prop_map(|number| serde_json::Value::Number(number.into()))
            .boxed(),
        arb_short_string()
            .prop_map(serde_json::Value::String)
            .boxed(),
    ])
    .boxed()
}

/// Shrinking `proptest` strategy emitting non-object [`serde_json::Value`] documents (`Null`, `Bool`, `Number`, `String`, and `Array`).
pub fn arb_non_object_os_entropy_settings_json() -> BoxedStrategy<serde_json::Value> {
    let null_doc = Just(serde_json::Value::Null);
    let bool_doc = any::<bool>().prop_map(serde_json::Value::Bool);
    let number_doc = Union::new([
        any::<i64>()
            .prop_map(|number| serde_json::Value::Number(number.into()))
            .boxed(),
        any::<u64>()
            .prop_map(|number| serde_json::Value::Number(number.into()))
            .boxed(),
    ]);
    let string_doc = arb_short_string().prop_map(serde_json::Value::String);
    let array_doc =
        collection::vec(arb_leaf_json_value(), 0..=6).prop_map(serde_json::Value::Array);
    Union::new([
        null_doc.boxed(),
        bool_doc.boxed(),
        number_doc.boxed(),
        string_doc.boxed(),
        array_doc.boxed(),
    ])
    .prop_map(|document| {
        invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
            replacement_document: Some(document),
            unexpected_entries: None,
        })
    })
    .boxed()
}

/// Shrinking `proptest` strategy emitting non-empty JSON objects carrying unrecognized configuration keys.
pub fn arb_extra_keys_os_entropy_settings_json() -> BoxedStrategy<serde_json::Value> {
    let key_strategy = Union::new([
        Just(String::new()).boxed(),
        Just(String::from("seed")).boxed(),
        Just(String::from("device")).boxed(),
        Just(String::from("min_draw_byte_length")).boxed(),
        Just(String::from("max_draw_byte_length")).boxed(),
        arb_short_string(),
    ]);
    collection::btree_map(key_strategy, arb_leaf_json_value(), 1..=6)
        .prop_map(|entries: BTreeMap<String, serde_json::Value>| {
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(entries),
            })
        })
        .boxed()
}

/// Shrinking `proptest` strategy emitting malformed [`serde_json::Value`] settings documents across non-object values and extra-key objects, configured for [`FileFailurePersistence`] regression-fixture replay.
pub fn arb_malformed_os_entropy_settings_json() -> BoxedStrategy<serde_json::Value> {
    Union::new([
        arb_non_object_os_entropy_settings_json(),
        arb_extra_keys_os_entropy_settings_json(),
    ])
    .boxed()
}

/// Deterministic seed-corpus entry pairing holder draw-width bounds, raw JSON or kind-spelling bytes, and framed fuzzer input bytes for `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsEntropySettingsFuzzSeedEntry {
    /// Deterministic label identifying the seeded boundary or malformed regression case.
    pub label: &'static str,
    /// Holder draw-width parameters associated with this seed entry.
    pub params: AdmitOsEntropySettingsParams,
    /// Raw UTF-8 JSON document or boundary spelling bytes carried by `fuzzer_input`.
    pub raw_bytes: Vec<u8>,
    /// Framed byte buffer (`[mode, min_le_u16, max_le_u16, narrow_min_le_u16, narrow_max_le_u16, ...raw_bytes]`) consumed by `fuzz/fuzz_targets/settings.rs`.
    pub fuzzer_input: Vec<u8>,
}

/// Deterministic seed corpus replaying boundary admissions, persisted malformed-document regressions, and seeded generator samples into `fuzz/fuzz_targets/settings.rs`.
pub type OsEntropySettingsFuzzSeedCorpus = Vec<OsEntropySettingsFuzzSeedEntry>;

fn encode_u16_le(value: usize) -> [u8; 2] {
    u16::try_from(value).unwrap_or(u16::MAX).to_le_bytes()
}

fn build_seed_entry(
    label: &'static str,
    mode: u8,
    params: AdmitOsEntropySettingsParams,
    narrow_min: usize,
    narrow_max: usize,
    raw_bytes: Vec<u8>,
) -> OsEntropySettingsFuzzSeedEntry {
    let [min0, min1] = encode_u16_le(params.min_draw_byte_length);
    let [max0, max1] = encode_u16_le(params.max_draw_byte_length);
    let [nmin0, nmin1] = encode_u16_le(narrow_min);
    let [nmax0, nmax1] = encode_u16_le(narrow_max);
    let mut fuzzer_input = Vec::with_capacity(9_usize.saturating_add(raw_bytes.len()));
    fuzzer_input.extend_from_slice(&[mode, min0, min1, max0, max1, nmin0, nmin1, nmax0, nmax1]);
    fuzzer_input.extend_from_slice(&raw_bytes);
    OsEntropySettingsFuzzSeedEntry {
        label,
        params,
        raw_bytes,
        fuzzer_input,
    }
}

/// Builds the deterministic seed corpus seeding `fuzz/fuzz_targets/settings.rs` from boundary fixtures, persisted malformed regressions, and seeded `proptest` malformed-settings generators.
#[must_use]
pub fn build_os_entropy_settings_fuzz_seed_corpus() -> OsEntropySettingsFuzzSeedCorpus {
    let default_params =
        build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides::default());
    let valid_json_bytes = serde_json::to_vec(&build_valid_os_entropy_settings_json())
        .expect("empty JSON object serializes to UTF-8 bytes");

    let mut corpus = vec![
        build_seed_entry(
            "valid-interior-default",
            0,
            default_params,
            40,
            48,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "valid-min-singleton",
            0,
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(OS_ENTROPY_MIN_DRAW_BYTE_LENGTH),
                max_draw_byte_length: Some(OS_ENTROPY_MIN_DRAW_BYTE_LENGTH),
            }),
            OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
            OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "valid-max-singleton",
            0,
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(OS_ENTROPY_MAX_DRAW_BYTE_LENGTH),
                max_draw_byte_length: Some(OS_ENTROPY_MAX_DRAW_BYTE_LENGTH),
            }),
            OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "valid-full-domain-with-widening-probe",
            2,
            default_params,
            16,
            128,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "invalid-zero-min-bounds",
            0,
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(0),
                max_draw_byte_length: Some(DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH),
            }),
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "invalid-exceeds-ceiling-bounds",
            0,
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH),
                max_draw_byte_length: Some(4097),
            }),
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            valid_json_bytes.clone(),
        ),
        build_seed_entry(
            "invalid-inverted-bounds",
            0,
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(96),
                max_draw_byte_length: Some(32),
            }),
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            valid_json_bytes,
        ),
    ];

    let fixed_malformed_docs = [
        ("malformed-null", serde_json::Value::Null),
        ("malformed-bool-true", serde_json::Value::Bool(true)),
        ("malformed-number", serde_json::Value::Number(0_u64.into())),
        (
            "malformed-string",
            serde_json::Value::String(String::from("os")),
        ),
        (
            "malformed-empty-array",
            serde_json::Value::Array(Vec::new()),
        ),
        (
            "malformed-unexpected-keys",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([
                    (
                        String::from("device"),
                        serde_json::Value::String(String::from("/dev/urandom")),
                    ),
                    (
                        String::from("seed"),
                        serde_json::Value::Number(7_u64.into()),
                    ),
                ])),
            }),
        ),
    ];
    for (label, doc) in fixed_malformed_docs {
        let raw_bytes = serde_json::to_vec(&doc).expect("malformed fixture JSON serializes");
        corpus.push(build_seed_entry(
            label,
            0,
            default_params,
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            raw_bytes,
        ));
    }

    for kind in OsEntropyJsonValueKind::ALL {
        corpus.push(build_seed_entry(
            "known-json-kind-spelling",
            1,
            default_params,
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            kind.name().as_bytes().to_vec(),
        ));
    }
    for unknown_spelling in [
        b"object".as_slice(),
        b"NULL".as_slice(),
        b"".as_slice(),
        b"{".as_slice(),
        &[0xFF_u8, 0xFE_u8],
    ] {
        corpus.push(build_seed_entry(
            "unknown-spelling-or-raw-bytes",
            3,
            default_params,
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            unknown_spelling.to_vec(),
        ));
    }

    let mut runner = seeded_runner(FUZZ_CORPUS_SEED);
    let malformed_json_strategy = arb_malformed_os_entropy_settings_json();
    let valid_params_strategy = arb_valid_os_entropy_settings_params();
    let invalid_params_strategy = arb_invalid_os_entropy_settings_params();
    for _ in 0..FUZZ_CORPUS_GENERATED_SAMPLES {
        let doc = malformed_json_strategy
            .new_tree(&mut runner)
            .expect("malformed settings JSON strategy produces a value tree")
            .current();
        let valid_p = valid_params_strategy
            .new_tree(&mut runner)
            .expect("valid settings params strategy produces a value tree")
            .current();
        let invalid_p = invalid_params_strategy
            .new_tree(&mut runner)
            .expect("invalid settings params strategy produces a value tree")
            .current();
        let raw_bytes = serde_json::to_vec(&doc).expect("generated JSON value serializes");
        corpus.push(build_seed_entry(
            "seeded-malformed-json-valid-params",
            0,
            valid_p,
            valid_p.min_draw_byte_length,
            valid_p.max_draw_byte_length,
            raw_bytes.clone(),
        ));
        corpus.push(build_seed_entry(
            "seeded-malformed-json-invalid-params",
            0,
            invalid_p,
            DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
            DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
            raw_bytes,
        ));
    }

    corpus
}
