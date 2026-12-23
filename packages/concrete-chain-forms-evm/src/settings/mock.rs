//! Reusable `test-support` `Option`-override builders, untrusted-document invalidator, standalone function mock, persisted regression fixtures, and deterministic shrinking `proptest` malformed-settings generator for [`super`] (`CR-09`, `LC-13`).

use std::collections::BTreeMap;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitEvmChainFormsSettingsFn, EvmChainFormsSettings, EvmChainFormsSettingsConformanceParams,
    EvmChainFormsSettingsConformancePayload, EvmChainFormsSettingsConformanceSuccessReturn,
    EvmChainFormsSettingsConstructorParams, EvmChainFormsSettingsDeps, EvmChainFormsSettingsParams,
    EvmChainFormsSettingsRegressionCase, EvmChainFormsSettingsReturn, MAX_REPORTED_KEY_BYTES,
    MAX_REPORTED_UNEXPECTED_KEYS, MalformedEvmChainFormsSettingsStrategy,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [
    0x45, 0x56, 0x4D, 0x5F, 0x53, 0x45, 0x54, 0x54, 0x49, 0x4E, 0x47, 0x53, 0x5F, 0x43, 0x4F, 0x4E,
    0x46, 0x4F, 0x52, 0x4D, 0x41, 0x4E, 0x43, 0x45, 0x5F, 0x53, 0x45, 0x45, 0x44, 0x5F, 0x56, 0x31,
];

const DEFAULT_CONFORMANCE_SEEDED_CASES: u32 = 48;

const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"rpc_url":"https://secret.example.invalid/token","allow_pq_rotation":true}"#;

/// Fieldless overrides struct for [`build_evm_chain_forms_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsDepsOverrides {}

/// Builds a valid fieldless [`EvmChainFormsSettingsDeps`] value.
#[must_use]
pub const fn build_evm_chain_forms_settings_deps(
    overrides: EvmChainFormsSettingsDepsOverrides,
) -> EvmChainFormsSettingsDeps {
    let EvmChainFormsSettingsDepsOverrides {} = overrides;
    EvmChainFormsSettingsDeps {}
}

/// Optional field overrides for [`build_evm_chain_forms_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsParamsOverrides {
    /// Optional replacement chain-forms member identifier (defaults to [`ChainFormsIdentifier::Evm`]).
    pub expected_member: Option<ChainFormsIdentifier>,
}

/// Builds a valid [`EvmChainFormsSettingsParams`] value defaulting `expected_member` to [`ChainFormsIdentifier::Evm`].
#[must_use]
pub fn build_evm_chain_forms_settings_params(
    overrides: EvmChainFormsSettingsParamsOverrides,
) -> EvmChainFormsSettingsParams {
    EvmChainFormsSettingsParams {
        expected_member: overrides
            .expected_member
            .unwrap_or(ChainFormsIdentifier::Evm),
    }
}

/// Fieldless overrides struct for [`build_evm_chain_forms_settings_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConstructorParamsOverrides {}

/// Builds a valid fieldless [`EvmChainFormsSettingsConstructorParams`] value.
#[must_use]
pub const fn build_evm_chain_forms_settings_constructor_params(
    overrides: EvmChainFormsSettingsConstructorParamsOverrides,
) -> EvmChainFormsSettingsConstructorParams {
    let EvmChainFormsSettingsConstructorParamsOverrides {} = overrides;
    EvmChainFormsSettingsConstructorParams {}
}

/// Fieldless overrides struct for [`build_evm_chain_forms_settings`] preserving the fixed Stage-1 `Base` EVM zero-setting invariants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsOverrides {}

/// Builds the valid admitted [`EvmChainFormsSettings`] value bound to [`ChainFormsIdentifier::Evm`] and [`ChainWordLayout::EvmWords256`].
#[must_use]
pub const fn build_evm_chain_forms_settings(
    overrides: EvmChainFormsSettingsOverrides,
) -> EvmChainFormsSettings {
    let EvmChainFormsSettingsOverrides {} = overrides;
    EvmChainFormsSettings {
        member_identifier: ChainFormsIdentifier::Evm,
        word_layout: ChainWordLayout::EvmWords256,
    }
}

/// Builds the sole valid Stage-1 `Base` EVM chain-forms configuration document (`{}`).
#[must_use]
pub fn build_valid_evm_chain_forms_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Corruptions applied to the empty-object baseline `{}` by [`invalidate_evm_chain_forms_settings_document`] (`CR-09`, `LC-13`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EvmChainFormsSettingsDocumentCorruptions {
    /// Optional replacement untrusted `serde_json::Value` substituting for the empty-object baseline `{}`.
    pub replacement_value: Option<serde_json::Value>,
    /// Optional extra top-level entries inserted into a JSON object document.
    pub extra_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupted untrusted `serde_json::Value` configuration document from [`build_valid_evm_chain_forms_settings_document`] without casts (`CR-09`, `LC-13`).
#[must_use]
pub fn invalidate_evm_chain_forms_settings_document(
    corruptions: EvmChainFormsSettingsDocumentCorruptions,
) -> serde_json::Value {
    let mut document = corruptions
        .replacement_value
        .unwrap_or_else(build_valid_evm_chain_forms_settings_document);
    if let Some(extra_entries) = corruptions.extra_entries
        && let serde_json::Value::Object(ref mut map) = document
    {
        for (key, value) in extra_entries {
            map.insert(key, value);
        }
    }
    document
}

/// Standalone function mock implementing [`AdmitEvmChainFormsSettingsFn`] with identical signature and zero extra parameters, returning built valid defaults.
pub fn mock_admit_evm_chain_forms_settings(
    deps: &EvmChainFormsSettingsDeps,
    params: EvmChainFormsSettingsParams,
    payload: serde_json::Value,
) -> EvmChainFormsSettingsReturn {
    let EvmChainFormsSettingsDeps {} = *deps;
    let _ = params;
    drop(payload);
    Ok(build_evm_chain_forms_settings(
        EvmChainFormsSettingsOverrides::default(),
    ))
}

const _: AdmitEvmChainFormsSettingsFn = mock_admit_evm_chain_forms_settings;

/// Optional field overrides for [`build_evm_chain_forms_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsRegressionCaseOverrides {
    /// Optional replacement routed chain-forms member identifier.
    pub expected_member: Option<ChainFormsIdentifier>,
    /// Optional replacement raw UTF-8 JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmChainFormsSettingsRegressionCase`] fixture defaulting to `ChainFormsIdentifier::Evm` with a forbidden extra-key JSON payload.
#[must_use]
pub fn build_evm_chain_forms_settings_regression_case(
    overrides: EvmChainFormsSettingsRegressionCaseOverrides,
) -> EvmChainFormsSettingsRegressionCase {
    EvmChainFormsSettingsRegressionCase {
        expected_member: overrides
            .expected_member
            .unwrap_or(ChainFormsIdentifier::Evm),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_settings_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConformanceParamsOverrides {
    /// Optional replacement seeded case count (defaults to `48`).
    pub seeded_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`EvmChainFormsSettingsConformanceParams`] value with deterministic defaults.
#[must_use]
pub fn build_evm_chain_forms_settings_conformance_params(
    overrides: EvmChainFormsSettingsConformanceParamsOverrides,
) -> EvmChainFormsSettingsConformanceParams {
    EvmChainFormsSettingsConformanceParams {
        seeded_cases: overrides
            .seeded_cases
            .unwrap_or(DEFAULT_CONFORMANCE_SEEDED_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_settings_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmChainFormsSettingsConformancePayloadOverrides {
    /// Optional replacement regression cases (defaults to [`persisted_evm_chain_forms_settings_regression_cases`]).
    pub regression_cases: Option<Vec<EvmChainFormsSettingsRegressionCase>>,
}

/// Builds a valid [`EvmChainFormsSettingsConformancePayload`] pre-loaded with [`persisted_evm_chain_forms_settings_regression_cases`].
#[must_use]
pub fn build_evm_chain_forms_settings_conformance_payload(
    overrides: EvmChainFormsSettingsConformancePayloadOverrides,
) -> EvmChainFormsSettingsConformancePayload {
    EvmChainFormsSettingsConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(persisted_evm_chain_forms_settings_regression_cases),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_settings_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConformanceSuccessReturnOverrides {
    /// Optional replacement verified-case count (defaults to `1`).
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`EvmChainFormsSettingsConformanceSuccessReturn`] value.
#[must_use]
pub fn build_evm_chain_forms_settings_conformance_success_return(
    overrides: EvmChainFormsSettingsConformanceSuccessReturnOverrides,
) -> EvmChainFormsSettingsConformanceSuccessReturn {
    EvmChainFormsSettingsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Returns the deterministic persisted reduced regression fixtures replayed strictly ahead of newly generated seeded cases (`CR-09`, `LC-13`).
#[must_use]
pub fn persisted_evm_chain_forms_settings_regression_cases()
-> Vec<EvmChainFormsSettingsRegressionCase> {
    let mut multibyte_overlong_key = "k".repeat(MAX_REPORTED_KEY_BYTES.saturating_sub(2));
    multibyte_overlong_key.push_str("\u{1F680}\u{4E2D}");
    let multibyte_json = format!(r#"{{"{multibyte_overlong_key}":{{"secret":"redacted_value"}}}}"#);

    let mut wide_entries = String::from("{");
    let wide_count = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(8);
    for index in 0..wide_count {
        if index > 0 {
            wide_entries.push(',');
        }
        wide_entries.push_str(&format!(r#""extra_knob_{index:02}":"secret_{index}""#));
    }
    wide_entries.push('}');

    vec![
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(b"{}".to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(b"{}".to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(b"null".to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(b"true".to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(b"155".to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(br#""secret_string_document""#.to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(br#"["secret_array_entry"]"#.to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(br#"{"":"empty_key_secret"}"#.to_vec()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides::default(),
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(multibyte_json.into_bytes()),
            },
        ),
        build_evm_chain_forms_settings_regression_case(
            EvmChainFormsSettingsRegressionCaseOverrides {
                expected_member: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(wide_entries.into_bytes()),
            },
        ),
    ]
}

fn arb_forbidden_evm_setting_key() -> proptest::strategy::BoxedStrategy<String> {
    prop_oneof![
        Just("rpc_url".to_owned()),
        Just("chain_id".to_owned()),
        Just("allow_pq_rotation".to_owned()),
        Just("secp256k1_migration_authority".to_owned()),
        Just("entropy_source".to_owned()),
        Just("signature_concrete".to_owned()),
        Just("gas_limit".to_owned()),
        Just("eip712_override".to_owned()),
    ]
    .boxed()
}

fn arb_overlong_multibyte_key() -> proptest::strategy::BoxedStrategy<String> {
    let prefix_min = MAX_REPORTED_KEY_BYTES.saturating_sub(3);
    let prefix_max = MAX_REPORTED_KEY_BYTES.saturating_sub(1);
    (
        prefix_min..=prefix_max,
        prop_oneof![Just("\u{00E9}"), Just("\u{4E2D}"), Just("\u{1F680}")],
        1_usize..=4_usize,
    )
        .prop_map(|(prefix_len, glyph, repeats)| {
            let mut key = "k".repeat(prefix_len);
            for _ in 0..repeats {
                key.push_str(glyph);
            }
            key
        })
        .boxed()
}

fn arb_unexpected_key_name() -> proptest::strategy::BoxedStrategy<String> {
    let overlong_ascii = (
        MAX_REPORTED_KEY_BYTES.saturating_add(1)..=MAX_REPORTED_KEY_BYTES.saturating_add(48),
        b'a'..=b'z',
    )
        .prop_map(|(len, byte)| String::from(char::from(byte)).repeat(len));

    prop_oneof![
        Just(String::new()),
        arb_forbidden_evm_setting_key(),
        arb_overlong_multibyte_key(),
        overlong_ascii,
        "[a-z0-9_.-]{1,24}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> MalformedEvmChainFormsSettingsStrategy {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<u64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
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

/// Deterministic shrinking `proptest` generator emitting all `5` [`super::NonObjectJsonKind`] variants and non-empty JSON objects spanning `1..=MAX_REPORTED_UNEXPECTED_KEYS + 8` keys (including empty keys, multi-byte UTF-8 keys exceeding [`MAX_REPORTED_KEY_BYTES`], and nested JSON values) (`CR-09`, `LC-13`).
pub fn malformed_evm_chain_forms_settings_strategy() -> MalformedEvmChainFormsSettingsStrategy {
    let max_keys = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(8);

    let single_empty_key = arb_nested_json_value().prop_map(|value| {
        invalidate_evm_chain_forms_settings_document(EvmChainFormsSettingsDocumentCorruptions {
            replacement_value: None,
            extra_entries: Some(BTreeMap::from([(String::new(), value)])),
        })
    });

    let single_overlong_multibyte = (arb_overlong_multibyte_key(), arb_nested_json_value())
        .prop_map(|(key, value)| {
            invalidate_evm_chain_forms_settings_document(EvmChainFormsSettingsDocumentCorruptions {
                replacement_value: None,
                extra_entries: Some(BTreeMap::from([(key, value)])),
            })
        });

    let small_non_empty_object = collection::btree_map(
        arb_unexpected_key_name(),
        arb_nested_json_value(),
        1..=MAX_REPORTED_UNEXPECTED_KEYS,
    )
    .prop_map(|entries| {
        invalidate_evm_chain_forms_settings_document(EvmChainFormsSettingsDocumentCorruptions {
            replacement_value: None,
            extra_entries: Some(entries),
        })
    });

    let wide_min = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(1);
    let wide_object = (
        wide_min..=max_keys,
        collection::vec(arb_nested_json_value(), max_keys),
    )
        .prop_map(|(count, values)| {
            let mut entries = BTreeMap::new();
            for (index, value) in values.into_iter().take(count).enumerate() {
                entries.insert(format!("extra_evm_setting_{index:03}"), value);
            }
            invalidate_evm_chain_forms_settings_document(EvmChainFormsSettingsDocumentCorruptions {
                replacement_value: None,
                extra_entries: Some(entries),
            })
        });

    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<u64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<String>().prop_map(serde_json::Value::String),
        collection::vec(arb_nested_json_value(), 0..=4).prop_map(serde_json::Value::Array),
        single_empty_key,
        single_overlong_multibyte,
        small_non_empty_object,
        wide_object,
    ]
    .boxed()
}
