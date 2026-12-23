//! Reusable `test-support` builders, untrusted settings-document invalidator, standalone function
//! mock, and seeded shrinking malformed-settings `proptest` generator for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    AdmitSettingsDeps, AdmitSettingsFn, AdmitSettingsParams, AdmitSettingsReturn,
    AdmitSettingsSuccessReturn, Blake3KeyedSettings, MAX_REPORTED_KEY_NAME_BYTES,
    MAX_REPORTED_UNEXPECTED_KEYS,
};

const SEEDED_MALFORMED_BATCH_COUNT: usize = 24;

/// Optional field overrides for [`build_admit_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_settings_deps(overrides: AdmitSettingsDepsOverrides) -> AdmitSettingsDeps {
    let AdmitSettingsDepsOverrides {} = overrides;
    AdmitSettingsDeps {}
}

/// Optional field overrides for [`build_admit_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsParams`] instance.
#[must_use]
pub const fn build_admit_settings_params(
    overrides: AdmitSettingsParamsOverrides,
) -> AdmitSettingsParams {
    let AdmitSettingsParamsOverrides {} = overrides;
    AdmitSettingsParams {}
}

/// Optional field overrides for [`build_blake3_keyed_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3KeyedSettingsOverrides {}

/// Builds a validated [`Blake3KeyedSettings`] value through [`super::admit_settings`] over `{}`.
#[must_use]
pub fn build_blake3_keyed_settings(overrides: Blake3KeyedSettingsOverrides) -> Blake3KeyedSettings {
    let Blake3KeyedSettingsOverrides {} = overrides;
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let empty_document = serde_json::Value::Object(serde_json::Map::new());
    super::admit_settings(&deps, params, empty_document)
        .expect("empty JSON object {} must be admitted by admit_settings")
        .settings
}

/// Optional field overrides for [`build_admit_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`Blake3KeyedSettings`] value.
    pub settings: Option<Blake3KeyedSettings>,
}

/// Builds a valid [`AdmitSettingsSuccessReturn`] defaulting to [`build_blake3_keyed_settings`].
#[must_use]
pub fn build_admit_settings_success_return(
    overrides: AdmitSettingsSuccessReturnOverrides,
) -> AdmitSettingsSuccessReturn {
    AdmitSettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default())
        }),
    }
}

/// Targeted untrusted settings-document corruptions for [`invalidate_blake3_keyed_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blake3KeyedSettingsCorruptions {
    /// Optional non-object JSON root replacing `{}` outright.
    pub non_object_root: Option<serde_json::Value>,
    /// Optional extra key-value entries inserted into `{}` when `non_object_root` is `None`.
    pub extra_keys: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupted untrusted [`serde_json::Value`] settings document carrying either a
/// non-object JSON root or unexpected keys, defaulting to a single unexpected key when no
/// corruption field is set.
#[must_use]
pub fn invalidate_blake3_keyed_settings(
    corruptions: Blake3KeyedSettingsCorruptions,
) -> serde_json::Value {
    if let Some(non_object_root) = corruptions.non_object_root {
        return non_object_root;
    }
    let mut entries = serde_json::Map::new();
    match corruptions.extra_keys {
        Some(extra_keys) if !extra_keys.is_empty() => {
            for (key, value) in extra_keys {
                entries.insert(key, value);
            }
        }
        None | Some(_) => {
            entries.insert(
                String::from("unexpected_setting"),
                serde_json::Value::Bool(true),
            );
        }
    }
    serde_json::Value::Object(entries)
}

/// Production-typed standalone function mock conforming to [`AdmitSettingsFn`] with zero extra
/// parameters.
pub fn mock_admit_settings(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    payload: serde_json::Value,
) -> AdmitSettingsReturn {
    let AdmitSettingsDeps {} = *deps;
    let AdmitSettingsParams {} = params;
    drop(payload);
    Ok(build_admit_settings_success_return(
        AdmitSettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitSettingsFn = mock_admit_settings;

fn arb_unexpected_key_name() -> BoxedStrategy<String> {
    let overlong_ascii = (
        MAX_REPORTED_KEY_NAME_BYTES.saturating_add(1)
            ..=MAX_REPORTED_KEY_NAME_BYTES.saturating_add(48),
        b'a'..=b'z',
    )
        .prop_map(|(len, ch)| String::from(char::from(ch)).repeat(len));

    let overlong_multibyte = (
        MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(3)
            ..=MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(1),
        prop_oneof![Just("\u{00E9}"), Just("\u{4E2D}"), Just("\u{1F680}")],
        0_usize..=4_usize,
    )
        .prop_map(|(prefix_len, multi, extra_repeats)| {
            let mut key = "p".repeat(prefix_len);
            for _ in 0..=extra_repeats {
                key.push_str(multi);
            }
            key
        });

    prop_oneof![
        Just(String::new()),
        "[a-z0-9_.-]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}\\u{4E00}-\\u{4E20}]{1,12}",
        overlong_ascii,
        overlong_multibyte,
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> BoxedStrategy<serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<String>().prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(2, 16, 4, |inner| {
        prop_oneof![
            collection::vec(inner.clone(), 0..=4).prop_map(serde_json::Value::Array),
            collection::btree_map(arb_unexpected_key_name(), inner, 0..=4)
                .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
        ]
    })
    .boxed()
}

/// Deterministic shrinking `proptest` strategy generating malformed `serde_json::Value` documents
/// covering all five non-object JSON kinds (`Null`, `Bool`, `Number`, `String`, `Array`) and
/// non-empty JSON objects spanning `1` through past [`MAX_REPORTED_UNEXPECTED_KEYS`] keys,
/// empty-string keys, multi-byte UTF-8 keys, keys exceeding [`MAX_REPORTED_KEY_NAME_BYTES`], and
/// arbitrary nested JSON values.
pub fn malformed_settings_document_strategy() -> BoxedStrategy<serde_json::Value> {
    let wide_min = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(1);
    let wide_max = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(12);
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        prop_oneof![
            any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
            any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        ],
        any::<String>().prop_map(serde_json::Value::String),
        collection::vec(arb_nested_json_value(), 0..=6).prop_map(serde_json::Value::Array),
        collection::btree_map(
            arb_unexpected_key_name(),
            arb_nested_json_value(),
            1..=MAX_REPORTED_UNEXPECTED_KEYS,
        )
        .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
        collection::btree_map(
            arb_unexpected_key_name(),
            arb_nested_json_value(),
            wide_min..=wide_max,
        )
        .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
    ]
    .boxed()
}

fn persisted_malformed_regression_fixtures() -> Vec<serde_json::Value> {
    let exact_count_entries: BTreeMap<String, serde_json::Value> = (0_usize
        ..MAX_REPORTED_UNEXPECTED_KEYS.saturating_sub(1))
        .map(|idx| {
            (
                format!("key_{idx:02}"),
                serde_json::Value::String(format!("SENTINEL_BOUNDARY_{idx}")),
            )
        })
        .chain(std::iter::once((
            "x".repeat(MAX_REPORTED_KEY_NAME_BYTES),
            serde_json::Value::String(String::from("SENTINEL_EXACT_128_BYTES")),
        )))
        .collect();

    let wide_entries: BTreeMap<String, serde_json::Value> = (0_usize
        ..MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(4))
        .map(|idx| {
            (
                format!("wide_{idx:02}"),
                serde_json::Value::Number(serde_json::Number::from(idx)),
            )
        })
        .collect();

    let overlong_ascii_key = "a".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_add(1));
    let mut two_byte_straddle = "a".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(1));
    two_byte_straddle.push('\u{00E9}');
    let mut three_byte_straddle = "b".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(2));
    three_byte_straddle.push('\u{4E2D}');
    let mut four_byte_straddle = "c".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(3));
    four_byte_straddle.push('\u{1F680}');

    vec![
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::Null),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::Bool(false)),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::Bool(true)),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::Number(serde_json::Number::from(0_u64))),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::String(String::from("{}"))),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(serde_json::Value::Array(Vec::new())),
            extra_keys: None,
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                String::new(),
                serde_json::Value::String(String::from("SENTINEL_EMPTY_KEY_SECRET")),
            )])),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                String::from("threads"),
                serde_json::Value::String(String::from("SENTINEL_SINGLE_KEY_SECRET")),
            )])),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(exact_count_entries),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(wide_entries),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                overlong_ascii_key,
                serde_json::Value::Bool(true),
            )])),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                two_byte_straddle,
                serde_json::Value::Bool(true),
            )])),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                three_byte_straddle,
                serde_json::Value::Bool(true),
            )])),
        }),
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: None,
            extra_keys: Some(BTreeMap::from([(
                four_byte_straddle,
                serde_json::Value::Bool(true),
            )])),
        }),
    ]
}

fn expand_seed(seed: u64) -> [u8; 32] {
    let bytes = seed.to_le_bytes();
    let mut expanded = [0_u8; 32];
    for (idx, slot) in expanded.iter_mut().enumerate() {
        let lane = idx.checked_rem(bytes.len()).unwrap_or(0);
        let salt = u8::try_from(idx.wrapping_mul(31)).unwrap_or(0);
        let lane_byte = bytes.get(lane).copied().unwrap_or(0);
        *slot = lane_byte ^ salt;
    }
    expanded
}

/// Generates a deterministic batch of malformed `serde_json::Value` settings documents by
/// replaying persisted reduced regression fixtures first and then drawing seeded samples from
/// [`malformed_settings_document_strategy`].
#[must_use]
pub fn build_malformed_settings_documents(seed: u64) -> Vec<serde_json::Value> {
    let mut documents = persisted_malformed_regression_fixtures();
    let seed_bytes = expand_seed(seed);
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = malformed_settings_document_strategy();
    for _ in 0..SEEDED_MALFORMED_BATCH_COUNT {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed_settings_document_strategy must produce a value tree");
        documents.push(tree.current());
    }
    documents
}
