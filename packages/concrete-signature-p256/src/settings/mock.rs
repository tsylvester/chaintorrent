//! Reusable `test-support` owned-object overrides, valid-object builders, standalone function
//! mock, shrinking malformed-settings `proptest` generator, and static persisted fuzz regression
//! corpus for [`super`] (`CR-03`, `LC08`).

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitP256SettingsDeps, AdmitP256SettingsFn, AdmitP256SettingsParams, AdmitP256SettingsPayload,
    AdmitP256SettingsReturn, P256MalformedSettingsStrategy, P256Settings,
    P256SettingsFuzzRegressionCase,
};

const DEFAULT_REGRESSION_CASE_NAME: &str = "misdirected_secret_key_object";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"signing_key_scalar":"00112233445566778899aabbccddeeff"}"#;

/// Static persisted regression corpus of reduced failing JSON inputs replayed by unit tests ahead
/// of newly generated seeded `proptest` samples (`CR-03`, `LC08`).
pub const P256_SETTINGS_FUZZ_REGRESSION_CORPUS: &[P256SettingsFuzzRegressionCase] = &[
    P256SettingsFuzzRegressionCase {
        name: "null_document",
        raw_json_bytes: b"null",
    },
    P256SettingsFuzzRegressionCase {
        name: "bool_document",
        raw_json_bytes: b"false",
    },
    P256SettingsFuzzRegressionCase {
        name: "number_document",
        raw_json_bytes: b"256",
    },
    P256SettingsFuzzRegressionCase {
        name: "string_secret_document",
        raw_json_bytes: br#""SENSITIVE_RAW_P256_SCALAR_DO_NOT_LEAK""#,
    },
    P256SettingsFuzzRegressionCase {
        name: "array_document",
        raw_json_bytes: br#"[{"nested_secret":"SENSITIVE_ARRAY_VALUE"}]"#,
    },
    P256SettingsFuzzRegressionCase {
        name: "empty_key_object",
        raw_json_bytes: br#"{"":"SENSITIVE_EMPTY_KEY_VALUE"}"#,
    },
    P256SettingsFuzzRegressionCase {
        name: "misdirected_operational_and_unicode_keys",
        raw_json_bytes: br#"{"zeta_timeout_ms":5000,"entropy_port":"SENSITIVE_SEED_HEX","alpha_key":"\u00e9","clef_\u00e9":{"nested":"SENSITIVE_NESTED_SECRET"}}"#,
    },
];

/// Optional field overrides for [`build_admit_p256_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitP256SettingsDeps`] value.
#[must_use]
pub const fn build_admit_p256_settings_deps(
    overrides: AdmitP256SettingsDepsOverrides,
) -> AdmitP256SettingsDeps {
    let AdmitP256SettingsDepsOverrides {} = overrides;
    AdmitP256SettingsDeps {}
}

/// Optional field overrides for [`build_admit_p256_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitP256SettingsParams`] value.
#[must_use]
pub const fn build_admit_p256_settings_params(
    overrides: AdmitP256SettingsParamsOverrides,
) -> AdmitP256SettingsParams {
    let AdmitP256SettingsParamsOverrides {} = overrides;
    AdmitP256SettingsParams {}
}

/// Optional field overrides for [`build_admit_p256_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsPayloadOverrides {}

/// Builds a valid fieldless [`AdmitP256SettingsPayload`] value.
#[must_use]
pub const fn build_admit_p256_settings_payload(
    overrides: AdmitP256SettingsPayloadOverrides,
) -> AdmitP256SettingsPayload {
    let AdmitP256SettingsPayloadOverrides {} = overrides;
    AdmitP256SettingsPayload {}
}

/// Optional field overrides for [`build_p256_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256SettingsOverrides {}

/// Builds an admitted [`P256Settings`] value through [`super::admit_p256_settings`] over an empty
/// JSON object (`{}`).
#[must_use]
pub fn build_p256_settings(overrides: P256SettingsOverrides) -> P256Settings {
    let P256SettingsOverrides {} = overrides;
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    super::admit_p256_settings(
        &deps,
        params,
        serde_json::Value::Object(serde_json::Map::new()),
    )
    .expect("empty JSON object {} must be admitted by admit_p256_settings")
}

/// Optional field overrides for [`build_p256_settings_fuzz_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256SettingsFuzzRegressionCaseOverrides {
    /// Optional replacement label for the regression fixture.
    pub name: Option<&'static str>,
    /// Optional replacement reduced UTF-8 JSON bytes.
    pub raw_json_bytes: Option<&'static [u8]>,
}

/// Builds a persisted [`P256SettingsFuzzRegressionCase`] fixture defaulting to a misdirected
/// extra-key JSON object carrying secret-like text.
#[must_use]
pub fn build_p256_settings_fuzz_regression_case(
    overrides: P256SettingsFuzzRegressionCaseOverrides,
) -> P256SettingsFuzzRegressionCase {
    P256SettingsFuzzRegressionCase {
        name: overrides.name.unwrap_or(DEFAULT_REGRESSION_CASE_NAME),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or(DEFAULT_REGRESSION_RAW_JSON_BYTES),
    }
}

/// Standalone function mock conforming to [`AdmitP256SettingsFn`] with zero extra parameters,
/// returning `Ok(build_p256_settings(Default::default()))`.
pub fn mock_admit_p256_settings(
    deps: &AdmitP256SettingsDeps,
    params: AdmitP256SettingsParams,
    payload: serde_json::Value,
) -> AdmitP256SettingsReturn {
    let AdmitP256SettingsDeps {} = *deps;
    let AdmitP256SettingsParams {} = params;
    drop(payload);
    Ok(build_p256_settings(P256SettingsOverrides::default()))
}

const _: AdmitP256SettingsFn = mock_admit_p256_settings;

fn arb_unexpected_key_name() -> proptest::strategy::BoxedStrategy<String> {
    let misdirected_operational = prop_oneof![
        Just(String::from("entropy_port")),
        Just(String::from("call_deadline_millis")),
        Just(String::from("timeout_ms")),
        Just(String::from("context")),
        Just(String::from("curve")),
        Just(String::from("signing_key")),
        Just(String::from("seed")),
        Just(String::from("hash_algorithm")),
    ];

    prop_oneof![
        Just(String::new()),
        misdirected_operational,
        "[a-zA-Z0-9_.-]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}\\u{4E00}-\\u{4E20}]{1,12}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> P256MalformedSettingsStrategy {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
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

/// Shrinking `proptest` generator producing every closed [`super::P256NonObjectJsonKind`] variant
/// (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects with one or more extra
/// keys (empty key, ASCII and Unicode keys, misdirected operational keys, multi-key sets, and
/// nested values) (`CR-03`, `LC08`).
pub fn arb_malformed_p256_settings() -> P256MalformedSettingsStrategy {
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
