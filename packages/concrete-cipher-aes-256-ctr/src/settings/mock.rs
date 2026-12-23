//! Reusable `test-support` owned-object overrides and builders, empty-object helper, untrusted
//! settings-document invalidator, standalone function mock, persisted regression fixtures, and
//! shrinking malformed-settings `proptest` generator for [`super`] (`CR-01`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitSettingsDeps, AdmitSettingsFn, AdmitSettingsParams, AdmitSettingsPayload,
    AdmitSettingsReturn, AdmitSettingsSuccessReturn, Aes256CtrSettings,
    MalformedSettingsDocumentStrategy, SettingsRegressionCase,
};

/// Optional field overrides for [`build_admit_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_settings_deps(overrides: AdmitSettingsDepsOverrides) -> AdmitSettingsDeps {
    let AdmitSettingsDepsOverrides {} = overrides;
    AdmitSettingsDeps {}
}

/// Optional field overrides for [`build_admit_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsParams`] instance.
#[must_use]
pub const fn build_admit_settings_params(
    overrides: AdmitSettingsParamsOverrides,
) -> AdmitSettingsParams {
    let AdmitSettingsParamsOverrides {} = overrides;
    AdmitSettingsParams {}
}

/// Optional field overrides for [`build_admit_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitSettingsPayloadOverrides {}

/// Builds a valid narrowed [`AdmitSettingsPayload`] instance.
#[must_use]
pub const fn build_admit_settings_payload(
    overrides: AdmitSettingsPayloadOverrides,
) -> AdmitSettingsPayload {
    let AdmitSettingsPayloadOverrides {} = overrides;
    AdmitSettingsPayload {}
}

/// Builds the sole admitted empty JSON object configuration document (`{}`) for `AES-256-CTR`.
#[must_use]
pub fn build_empty_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Optional field overrides for [`build_aes_256_ctr_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256CtrSettingsOverrides {}

/// Builds a valid [`Aes256CtrSettings`] instance exclusively through [`super::admit_settings`]
/// over [`build_empty_settings_document`].
#[must_use]
pub fn build_aes_256_ctr_settings(overrides: Aes256CtrSettingsOverrides) -> Aes256CtrSettings {
    let Aes256CtrSettingsOverrides {} = overrides;
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    super::admit_settings(&deps, params, build_empty_settings_document())
        .expect("empty JSON object {} must be admitted by admit_settings")
        .settings
}

/// Optional field overrides for [`build_admit_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`Aes256CtrSettings`] value.
    pub settings: Option<Aes256CtrSettings>,
}

/// Builds a valid [`AdmitSettingsSuccessReturn`] defaulting to [`build_aes_256_ctr_settings`].
#[must_use]
pub fn build_admit_settings_success_return(
    overrides: AdmitSettingsSuccessReturnOverrides,
) -> AdmitSettingsSuccessReturn {
    AdmitSettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_aes_256_ctr_settings(Aes256CtrSettingsOverrides::default())),
    }
}

const DEFAULT_REGRESSION_CASE_NAME: &str = "cipher_parameter_override_object";
const DEFAULT_REGRESSION_RAW_JSON: &str =
    r#"{"counter_layout":"96/32","key_bytes":"SENTINEL_AES256_KEY_SECRET"}"#;

/// Optional field overrides for [`build_settings_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsRegressionCaseOverrides {
    /// Optional replacement descriptive identifier for the persisted regression fixture.
    pub case_name: Option<&'static str>,
    /// Optional replacement reduced raw UTF-8 JSON document.
    pub raw_json: Option<&'static str>,
}

/// Builds a [`SettingsRegressionCase`] defaulting to a reduced cipher-parameter override JSON
/// object carrying a sentinel secret value.
#[must_use]
pub fn build_settings_regression_case(
    overrides: SettingsRegressionCaseOverrides,
) -> SettingsRegressionCase {
    SettingsRegressionCase {
        case_name: overrides.case_name.unwrap_or(DEFAULT_REGRESSION_CASE_NAME),
        raw_json: overrides.raw_json.unwrap_or(DEFAULT_REGRESSION_RAW_JSON),
    }
}

/// Persisted reduced regression fixtures replayed ahead of newly generated seeded `proptest`
/// samples (`CR-01`).
pub const SETTINGS_REGRESSION_CASES: &[SettingsRegressionCase] = &[
    SettingsRegressionCase {
        case_name: "null_document",
        raw_json: "null",
    },
    SettingsRegressionCase {
        case_name: "boolean_false_document",
        raw_json: "false",
    },
    SettingsRegressionCase {
        case_name: "boolean_true_document",
        raw_json: "true",
    },
    SettingsRegressionCase {
        case_name: "number_document",
        raw_json: "256",
    },
    SettingsRegressionCase {
        case_name: "text_secret_document",
        raw_json: r#""SENTINEL_RAW_TEXT_SECRET""#,
    },
    SettingsRegressionCase {
        case_name: "array_secret_document",
        raw_json: r#"[{"nested":"SENTINEL_ARRAY_SECRET"}]"#,
    },
    SettingsRegressionCase {
        case_name: "empty_key_object",
        raw_json: r#"{"":"SENTINEL_EMPTY_KEY_SECRET"}"#,
    },
    SettingsRegressionCase {
        case_name: "cipher_parameters_and_unicode_keys",
        raw_json: r#"{"key_bytes":32,"counter_layout":"96/32","block_bytes":16,"iv_\u00e9":{"secret":"SENTINEL_NESTED_SECRET"}}"#,
    },
];

/// Untrusted boundary payload corruptions for [`invalidate_admit_settings_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitSettingsPayloadCorruptions {
    /// Optional replacement JSON value overriding `{}` outright (such as a non-object document).
    pub replacement_document: Option<serde_json::Value>,
    /// Optional extra configuration key-value entries inserted into `{}` when
    /// `replacement_document` is `None`.
    pub extra_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupted untrusted [`serde_json::Value`] configuration document from
/// [`build_empty_settings_document`], defaulting to a single unexpected key when no corruption is
/// specified.
#[must_use]
pub fn invalidate_admit_settings_payload(
    corruptions: AdmitSettingsPayloadCorruptions,
) -> serde_json::Value {
    if let Some(replacement_document) = corruptions.replacement_document {
        return replacement_document;
    }
    let mut document = build_empty_settings_document();
    let entries = document
        .as_object_mut()
        .expect("build_empty_settings_document always returns a JSON object");
    match corruptions.extra_entries {
        Some(extra_entries) if !extra_entries.is_empty() => {
            for (key, value) in extra_entries {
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
    document
}

/// Production-typed standalone function mock implementing [`AdmitSettingsFn`] with identical
/// signature and zero extra parameters, returning
/// `Ok(build_admit_settings_success_return(Default::default()))`.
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
    let cipher_parameter_keys = prop_oneof![
        Just(String::from("key_bytes")),
        Just(String::from("block_bytes")),
        Just(String::from("counter_layout")),
        Just(String::from("iv_bits")),
        Just(String::from("counter_bits")),
        Just(String::from("max_addressable_bytes")),
        Just(String::from("key")),
        Just(String::from("iv")),
    ];

    prop_oneof![
        Just(String::new()),
        cipher_parameter_keys,
        "[a-zA-Z0-9_.-]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}\\u{4E00}-\\u{4E20}]{1,12}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> MalformedSettingsDocumentStrategy {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        Just(serde_json::Value::String(String::from(
            "SENTINEL_SECRET_KEY_MATERIAL"
        ))),
        any::<String>().prop_map(serde_json::Value::String),
    ];

    leaf.prop_recursive(3, 16, 4, |inner| {
        prop_oneof![
            collection::vec(inner.clone(), 0..=4).prop_map(serde_json::Value::Array),
            collection::btree_map(arb_unexpected_key_name(), inner, 0..=4)
                .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
        ]
    })
    .boxed()
}

/// Shrinking `proptest` generator emitting every non-object [`super::UnexpectedJsonValueKind`]
/// (`Null`, `Boolean`, `Number`, `Text`, `Array`) and non-empty JSON objects with one or more
/// extra keys (empty key, cipher-parameter-like keys, Unicode keys, multi-key objects, and nested
/// secret-like values) (`CR-01`).
pub fn arb_malformed_settings_document() -> MalformedSettingsDocumentStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        prop_oneof![
            any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
            any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        ],
        any::<String>().prop_map(serde_json::Value::String),
        collection::vec(arb_nested_json_value(), 0..=6).prop_map(serde_json::Value::Array),
        collection::btree_map(arb_unexpected_key_name(), arb_nested_json_value(), 1..=8)
            .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
    ]
    .boxed()
}
