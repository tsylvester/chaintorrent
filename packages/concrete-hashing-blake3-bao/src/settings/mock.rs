//! Reusable `test-support` builders, valid settings document builder, standalone function mock,
//! and deterministic shrinking malformed-document `proptest` generator for [`super`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsFn, AdmitBlake3BaoSettingsParams,
    AdmitBlake3BaoSettingsReturn, AdmitBlake3BaoSettingsSuccessReturn, Blake3BaoSettings,
    MAX_UNEXPECTED_KEY_NAME_BYTES, MAX_UNEXPECTED_KEY_NAMES_REPORTED,
};

/// Optional field overrides for [`build_admit_blake3_bao_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitBlake3BaoSettingsDeps`] value.
#[must_use]
pub const fn build_admit_blake3_bao_settings_deps(
    overrides: AdmitBlake3BaoSettingsDepsOverrides,
) -> AdmitBlake3BaoSettingsDeps {
    let AdmitBlake3BaoSettingsDepsOverrides {} = overrides;
    AdmitBlake3BaoSettingsDeps {}
}

/// Optional field overrides for [`build_admit_blake3_bao_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitBlake3BaoSettingsParams`] value.
#[must_use]
pub const fn build_admit_blake3_bao_settings_params(
    overrides: AdmitBlake3BaoSettingsParamsOverrides,
) -> AdmitBlake3BaoSettingsParams {
    let AdmitBlake3BaoSettingsParamsOverrides {} = overrides;
    AdmitBlake3BaoSettingsParams {}
}

/// Optional field overrides for [`build_blake3_bao_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake3BaoSettingsOverrides {}

/// Builds the sole valid zero-setting JSON document (`{}`) for `BLAKE3`/`Bao` settings admission.
#[must_use]
pub fn build_valid_blake3_bao_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Builds a validated [`Blake3BaoSettings`] token through [`super::admit_blake3_bao_settings`]
/// over [`build_valid_blake3_bao_settings_document`].
#[must_use]
pub fn build_blake3_bao_settings(overrides: Blake3BaoSettingsOverrides) -> Blake3BaoSettings {
    let Blake3BaoSettingsOverrides {} = overrides;
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let payload = build_valid_blake3_bao_settings_document();
    super::admit_blake3_bao_settings(&deps, params, payload)
        .expect("empty JSON object {} must be admitted by admit_blake3_bao_settings")
        .settings
}

/// Optional field overrides for [`build_admit_blake3_bao_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`Blake3BaoSettings`] token.
    pub settings: Option<Blake3BaoSettings>,
}

/// Builds a valid [`AdmitBlake3BaoSettingsSuccessReturn`] defaulting to
/// [`build_blake3_bao_settings`].
#[must_use]
pub fn build_admit_blake3_bao_settings_success_return(
    overrides: AdmitBlake3BaoSettingsSuccessReturnOverrides,
) -> AdmitBlake3BaoSettingsSuccessReturn {
    AdmitBlake3BaoSettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_blake3_bao_settings(Blake3BaoSettingsOverrides::default())),
    }
}

/// Standalone function mock conforming to [`AdmitBlake3BaoSettingsFn`] with zero extra parameters.
pub fn mock_admit_blake3_bao_settings(
    deps: &AdmitBlake3BaoSettingsDeps,
    params: AdmitBlake3BaoSettingsParams,
    payload: serde_json::Value,
) -> AdmitBlake3BaoSettingsReturn {
    let AdmitBlake3BaoSettingsDeps {} = *deps;
    let AdmitBlake3BaoSettingsParams {} = params;
    drop(payload);
    Ok(build_admit_blake3_bao_settings_success_return(
        AdmitBlake3BaoSettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitBlake3BaoSettingsFn = mock_admit_blake3_bao_settings;

fn arb_unexpected_key_name() -> BoxedStrategy<String> {
    let overlong_ascii = (
        MAX_UNEXPECTED_KEY_NAME_BYTES.saturating_add(1)
            ..=MAX_UNEXPECTED_KEY_NAME_BYTES.saturating_add(48),
        b'a'..=b'z',
    )
        .prop_map(|(len, ch)| String::from(char::from(ch)).repeat(len));

    let overlong_multibyte = (
        MAX_UNEXPECTED_KEY_NAME_BYTES.saturating_sub(3)
            ..=MAX_UNEXPECTED_KEY_NAME_BYTES.saturating_sub(1),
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

/// Deterministic shrinking `proptest` generator producing every non-object JSON kind (`Null`,
/// `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects spanning `1` through past
/// [`MAX_UNEXPECTED_KEY_NAMES_REPORTED`] keys, empty-string keys, multi-byte UTF-8 keys, keys
/// exceeding [`MAX_UNEXPECTED_KEY_NAME_BYTES`], and arbitrary nested JSON values.
pub fn arb_malformed_blake3_bao_settings_document() -> BoxedStrategy<serde_json::Value> {
    let wide_min = MAX_UNEXPECTED_KEY_NAMES_REPORTED.saturating_add(1);
    let wide_max = MAX_UNEXPECTED_KEY_NAMES_REPORTED.saturating_add(12);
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
            1..=MAX_UNEXPECTED_KEY_NAMES_REPORTED,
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
