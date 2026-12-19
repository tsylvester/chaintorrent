//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, standalone function mock, shrinking malformed-JSON `proptest` strategy, and persisted fuzz regression fixture for [`super`] (`CR-03`).

use std::collections::BTreeSet;

use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsFn, AdmitMlDsa87SettingsParams,
    AdmitMlDsa87SettingsReturn, AdmitMlDsa87SettingsSuccessReturn,
    MalformedMlDsa87SettingsValueStrategy, MlDsa87Settings, MlDsa87SettingsFuzzRegressionCase,
    MlDsa87SettingsParams, UnexpectedConfigurationKeys, UnexpectedConfigurationKeysParams,
    UnknownUnexpectedJsonKindNameError, UnknownUnexpectedJsonKindNameErrorParams,
};

const DEFAULT_PRIMARY_UNEXPECTED_KEY: &str = "unexpected_setting";
const DEFAULT_UNRECOGNIZED_JSON_KIND_NAME: &str = "object";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"secret_seed":"00112233445566778899aabbccddeeff"}"#;

/// Unit overrides struct for [`build_ml_dsa_87_settings_params`] and [`build_ml_dsa_87_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87SettingsParamsOverrides;

/// Builds [`MlDsa87SettingsParams`].
#[must_use]
pub fn build_ml_dsa_87_settings_params(
    _overrides: MlDsa87SettingsParamsOverrides,
) -> MlDsa87SettingsParams {
    MlDsa87SettingsParams {}
}

/// Builds a sealed [`MlDsa87Settings`] value.
#[must_use]
pub fn build_ml_dsa_87_settings(overrides: MlDsa87SettingsParamsOverrides) -> MlDsa87Settings {
    let MlDsa87SettingsParams {} = build_ml_dsa_87_settings_params(overrides);
    MlDsa87Settings { _seal: () }
}

/// Optional field overrides for [`build_unexpected_configuration_keys_params`] and [`build_unexpected_configuration_keys`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnexpectedConfigurationKeysParamsOverrides {
    /// Optional replacement required first unexpected configuration key (`"unexpected_setting"` by default).
    pub primary_key: Option<String>,
    /// Optional replacement additional unexpected configuration keys (empty set by default).
    pub additional_keys: Option<BTreeSet<String>>,
}

/// Builds valid [`UnexpectedConfigurationKeysParams`].
#[must_use]
pub fn build_unexpected_configuration_keys_params(
    overrides: UnexpectedConfigurationKeysParamsOverrides,
) -> UnexpectedConfigurationKeysParams {
    UnexpectedConfigurationKeysParams {
        primary_key: overrides
            .primary_key
            .unwrap_or_else(|| DEFAULT_PRIMARY_UNEXPECTED_KEY.to_owned()),
        additional_keys: overrides.additional_keys.unwrap_or_default(),
    }
}

/// Builds a non-empty [`UnexpectedConfigurationKeys`] collection.
#[must_use]
pub fn build_unexpected_configuration_keys(
    overrides: UnexpectedConfigurationKeysParamsOverrides,
) -> UnexpectedConfigurationKeys {
    let params = build_unexpected_configuration_keys_params(overrides);
    let mut keys = params.additional_keys;
    keys.insert(params.primary_key);
    UnexpectedConfigurationKeys { keys }
}

/// Optional field overrides for [`build_unknown_unexpected_json_kind_name_error_params`] and [`build_unknown_unexpected_json_kind_name_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnknownUnexpectedJsonKindNameErrorParamsOverrides {
    /// Optional replacement unrecognized non-object JSON value-kind name (`"object"` by default).
    pub unrecognized_name: Option<String>,
}

/// Builds valid [`UnknownUnexpectedJsonKindNameErrorParams`].
#[must_use]
pub fn build_unknown_unexpected_json_kind_name_error_params(
    overrides: UnknownUnexpectedJsonKindNameErrorParamsOverrides,
) -> UnknownUnexpectedJsonKindNameErrorParams {
    UnknownUnexpectedJsonKindNameErrorParams {
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| DEFAULT_UNRECOGNIZED_JSON_KIND_NAME.to_owned()),
    }
}

/// Builds an [`UnknownUnexpectedJsonKindNameError`].
#[must_use]
pub fn build_unknown_unexpected_json_kind_name_error(
    overrides: UnknownUnexpectedJsonKindNameErrorParamsOverrides,
) -> UnknownUnexpectedJsonKindNameError {
    let params = build_unknown_unexpected_json_kind_name_error_params(overrides);
    UnknownUnexpectedJsonKindNameError {
        unrecognized_name: params.unrecognized_name,
    }
}

/// Unit overrides struct for [`build_admit_ml_dsa_87_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsDepsOverrides;

/// Builds [`AdmitMlDsa87SettingsDeps`].
#[must_use]
pub fn build_admit_ml_dsa_87_settings_deps(
    _overrides: AdmitMlDsa87SettingsDepsOverrides,
) -> AdmitMlDsa87SettingsDeps {
    AdmitMlDsa87SettingsDeps {}
}

/// Unit overrides struct for [`build_admit_ml_dsa_87_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsParamsOverrides;

/// Builds [`AdmitMlDsa87SettingsParams`].
#[must_use]
pub fn build_admit_ml_dsa_87_settings_params(
    _overrides: AdmitMlDsa87SettingsParamsOverrides,
) -> AdmitMlDsa87SettingsParams {
    AdmitMlDsa87SettingsParams {}
}

/// Optional field overrides for [`build_admit_ml_dsa_87_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsSuccessReturnOverrides {
    /// Optional replacement sealed [`MlDsa87Settings`] value.
    pub settings: Option<MlDsa87Settings>,
}

/// Builds [`AdmitMlDsa87SettingsSuccessReturn`].
#[must_use]
pub fn build_admit_ml_dsa_87_settings_success_return(
    overrides: AdmitMlDsa87SettingsSuccessReturnOverrides,
) -> AdmitMlDsa87SettingsSuccessReturn {
    AdmitMlDsa87SettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides)),
    }
}

/// Optional field overrides for [`build_ml_dsa_87_settings_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87SettingsFuzzRegressionCaseOverrides {
    /// Optional replacement reduced UTF-8 JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a persisted [`MlDsa87SettingsFuzzRegressionCase`] fixture defaulting to an extra-key JSON payload.
#[must_use]
pub fn build_ml_dsa_87_settings_fuzz_regression_case(
    overrides: MlDsa87SettingsFuzzRegressionCaseOverrides,
) -> MlDsa87SettingsFuzzRegressionCase {
    MlDsa87SettingsFuzzRegressionCase {
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Standalone function mock implementing [`AdmitMlDsa87SettingsFn`] with built success defaults.
pub fn mock_admit_ml_dsa_87_settings(
    _deps: &AdmitMlDsa87SettingsDeps,
    _params: AdmitMlDsa87SettingsParams,
    _payload: serde_json::Value,
) -> AdmitMlDsa87SettingsReturn {
    Ok(build_admit_ml_dsa_87_settings_success_return(
        AdmitMlDsa87SettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitMlDsa87SettingsFn = mock_admit_ml_dsa_87_settings;

/// Builds the sole valid empty-object JSON settings document (`{}`) for `ML-DSA-87` (`CR-03`).
#[must_use]
pub fn build_valid_ml_dsa_87_settings_value() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

fn arb_any_nested_json_value() -> MalformedMlDsa87SettingsValueStrategy {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<u64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<String>().prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(3, 16, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..=4).prop_map(serde_json::Value::Array),
            proptest::collection::btree_map(any::<String>(), inner, 0..=4)
                .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
        ]
    })
    .boxed()
}

/// Shrinking `proptest` generator producing every non-object `serde_json::Value` variant and non-empty JSON objects with extra keys (`CR-03`).
pub fn arb_malformed_ml_dsa_87_settings_value() -> MalformedMlDsa87SettingsValueStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<u64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        any::<String>().prop_map(serde_json::Value::String),
        proptest::collection::vec(arb_any_nested_json_value(), 0..=4)
            .prop_map(serde_json::Value::Array),
        proptest::collection::btree_map(any::<String>(), arb_any_nested_json_value(), 1..=6)
            .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
    ]
    .boxed()
}
