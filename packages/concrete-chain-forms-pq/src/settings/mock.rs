//! Reusable `test-support` `Option`-override builders, standalone function mock, persisted regression fixtures, and shrinking `proptest` malformed-settings generator for [`super`] (`CR-09`, `LC-13`, `LC04`).

use std::collections::BTreeMap;

use chain_forms_port::declaration::ChainFormsIdentifier;
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsFn, AdmitPqChainFormsSettingsParams,
    AdmitPqChainFormsSettingsReturn, AdmitPqChainFormsSettingsSuccessReturn,
    MAX_REPORTED_UNEXPECTED_KEYS, MalformedPqChainFormsSettingsDocumentStrategy,
    PqChainFormsSettings, PqChainFormsSettingsRegressionCase,
};

const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"rpc_url":"https://secret.example.invalid/token","allow_evm_fallback":true}"#;

/// Fieldless overrides struct for [`build_admit_pq_chain_forms_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitPqChainFormsSettingsDeps`] value.
#[must_use]
pub const fn build_admit_pq_chain_forms_settings_deps(
    overrides: AdmitPqChainFormsSettingsDepsOverrides,
) -> AdmitPqChainFormsSettingsDeps {
    let AdmitPqChainFormsSettingsDepsOverrides {} = overrides;
    AdmitPqChainFormsSettingsDeps {}
}

/// Optional field overrides for [`build_admit_pq_chain_forms_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsParamsOverrides {
    /// Optional replacement chain-forms member identifier (defaults to [`ChainFormsIdentifier::Pq`]).
    pub member_identifier: Option<ChainFormsIdentifier>,
}

/// Builds a valid [`AdmitPqChainFormsSettingsParams`] value defaulting `member_identifier` to [`ChainFormsIdentifier::Pq`].
#[must_use]
pub fn build_admit_pq_chain_forms_settings_params(
    overrides: AdmitPqChainFormsSettingsParamsOverrides,
) -> AdmitPqChainFormsSettingsParams {
    AdmitPqChainFormsSettingsParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(ChainFormsIdentifier::Pq),
    }
}

/// Fieldless overrides struct for [`build_pq_chain_forms_settings`] preserving the invariant that valid `PqChainFormsSettings` binds [`ChainFormsIdentifier::Pq`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqChainFormsSettingsOverrides {}

/// Builds the valid admitted [`PqChainFormsSettings`] witness bound to [`ChainFormsIdentifier::Pq`].
#[must_use]
pub const fn build_pq_chain_forms_settings(
    overrides: PqChainFormsSettingsOverrides,
) -> PqChainFormsSettings {
    let PqChainFormsSettingsOverrides {} = overrides;
    PqChainFormsSettings {
        member_identifier: ChainFormsIdentifier::Pq,
    }
}

/// Optional field overrides for [`build_admit_pq_chain_forms_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`PqChainFormsSettings`] witness.
    pub settings: Option<PqChainFormsSettings>,
}

/// Builds a valid [`AdmitPqChainFormsSettingsSuccessReturn`] value defaulting `settings` via [`build_pq_chain_forms_settings`].
#[must_use]
pub fn build_admit_pq_chain_forms_settings_success_return(
    overrides: AdmitPqChainFormsSettingsSuccessReturnOverrides,
) -> AdmitPqChainFormsSettingsSuccessReturn {
    AdmitPqChainFormsSettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_pq_chain_forms_settings(PqChainFormsSettingsOverrides {})),
    }
}

/// Standalone function mock implementing [`AdmitPqChainFormsSettingsFn`] with identical signature and zero extra parameters, returning built valid defaults.
pub fn mock_admit_pq_chain_forms_settings(
    deps: &AdmitPqChainFormsSettingsDeps,
    params: AdmitPqChainFormsSettingsParams,
    payload: serde_json::Value,
) -> AdmitPqChainFormsSettingsReturn {
    let AdmitPqChainFormsSettingsDeps {} = *deps;
    let _ = params;
    drop(payload);
    Ok(build_admit_pq_chain_forms_settings_success_return(
        AdmitPqChainFormsSettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitPqChainFormsSettingsFn = mock_admit_pq_chain_forms_settings;

/// Optional field overrides for [`build_pq_chain_forms_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqChainFormsSettingsRegressionCaseOverrides {
    /// Optional replacement routed chain-forms member identifier (defaults to [`ChainFormsIdentifier::Pq`]).
    pub member_identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement raw UTF-8 JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqChainFormsSettingsRegressionCase`] fixture defaulting to [`ChainFormsIdentifier::Pq`] with a forbidden extra-key JSON payload.
#[must_use]
pub fn build_pq_chain_forms_settings_regression_case(
    overrides: PqChainFormsSettingsRegressionCaseOverrides,
) -> PqChainFormsSettingsRegressionCase {
    PqChainFormsSettingsRegressionCase {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(ChainFormsIdentifier::Pq),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Returns the deterministic persisted reduced regression fixtures replayed by unit tests against [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
#[must_use]
pub fn persisted_pq_chain_forms_settings_regression_cases()
-> Vec<PqChainFormsSettingsRegressionCase> {
    let mut wide_entries = String::from("{");
    let wide_count = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(8);
    for index in 0..wide_count {
        if index > 0 {
            wide_entries.push(',');
        }
        wide_entries.push_str(&format!(r#""extra_pq_knob_{index:02}":"secret_{index}""#));
    }
    wide_entries.push('}');

    vec![
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(b"{}".to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Evm),
                raw_json_bytes: Some(b"{}".to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(b"null".to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(b"true".to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(b"512".to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(br#""secret_string_document""#.to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(br#"["secret_array_entry"]"#.to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(br#"{"":"empty_key_secret"}"#.to_vec()),
            },
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides::default(),
        ),
        build_pq_chain_forms_settings_regression_case(
            PqChainFormsSettingsRegressionCaseOverrides {
                member_identifier: Some(ChainFormsIdentifier::Pq),
                raw_json_bytes: Some(wide_entries.into_bytes()),
            },
        ),
    ]
}

fn arb_forbidden_pq_setting_key() -> proptest::strategy::BoxedStrategy<String> {
    prop_oneof![
        Just("rpc_url".to_owned()),
        Just("chain_id".to_owned()),
        Just("allow_secp256k1_signing".to_owned()),
        Just("signature_concrete".to_owned()),
        Just("entropy_source".to_owned()),
        Just("qrvm_word_bytes".to_owned()),
        Just("principal_width".to_owned()),
        Just("caip2_namespace_override".to_owned()),
    ]
    .boxed()
}

fn arb_unexpected_key_name() -> proptest::strategy::BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        arb_forbidden_pq_setting_key(),
        "[a-z0-9_.-]{1,24}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> MalformedPqChainFormsSettingsDocumentStrategy {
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

/// Deterministic shrinking `proptest` generator emitting all non-object JSON kinds (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects including documents exceeding [`MAX_REPORTED_UNEXPECTED_KEYS`] keys (`CR-09`, `LC-13`, `LC04`).
pub fn arb_malformed_pq_chain_forms_settings_document()
-> MalformedPqChainFormsSettingsDocumentStrategy {
    let wide_min = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(1);
    let wide_max = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(12);

    let single_empty_key = arb_nested_json_value().prop_map(|value| {
        let mut map = serde_json::Map::new();
        map.insert(String::new(), value);
        serde_json::Value::Object(map)
    });

    let small_non_empty_object = collection::btree_map(
        arb_unexpected_key_name(),
        arb_nested_json_value(),
        1..=MAX_REPORTED_UNEXPECTED_KEYS,
    )
    .prop_map(|entries: BTreeMap<String, serde_json::Value>| {
        serde_json::Value::Object(entries.into_iter().collect())
    });

    let wide_object = (
        wide_min..=wide_max,
        collection::vec(arb_nested_json_value(), wide_max),
    )
        .prop_map(|(count, values)| {
            let mut map = serde_json::Map::new();
            for (index, value) in values.into_iter().take(count).enumerate() {
                map.insert(format!("extra_pq_setting_{index:03}"), value);
            }
            serde_json::Value::Object(map)
        });

    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<u64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<String>().prop_map(serde_json::Value::String),
        collection::vec(arb_nested_json_value(), 0..=4).prop_map(serde_json::Value::Array),
        single_empty_key,
        small_non_empty_object,
        wide_object,
    ]
    .boxed()
}
