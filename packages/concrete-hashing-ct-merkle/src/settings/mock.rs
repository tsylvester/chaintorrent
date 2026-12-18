//! Reusable `test-support` builders, untrusted settings-document invalidator, standalone function mock, and
//! shrinking malformed-settings `proptest` generator for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use hashing_port::declaration::HashingIdentifier;
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsParams, AdmitCtMerkleSettingsReturn,
    AdmitCtMerkleSettingsSuccessReturn, CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleJsonKindNameError,
    CtMerkleJsonKindNameErrorConstructorParams, CtMerkleSettings,
    CtMerkleSettingsConstructorParams, MAX_REPORTED_UNEXPECTED_SETTING_KEYS,
};

/// Optional field overrides for [`build_admit_ct_merkle_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitCtMerkleSettingsDeps`].
#[must_use]
pub fn build_admit_ct_merkle_settings_deps(
    _overrides: AdmitCtMerkleSettingsDepsOverrides,
) -> AdmitCtMerkleSettingsDeps {
    AdmitCtMerkleSettingsDeps {}
}

/// Optional field overrides for [`build_admit_ct_merkle_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsParamsOverrides {
    /// Optional replacement [`HashingIdentifier`] (defaults to [`CT_MERKLE_MEMBER_IDENTIFIER`]).
    pub member_identifier: Option<HashingIdentifier>,
}

/// Builds a valid [`AdmitCtMerkleSettingsParams`] defaulting to [`CT_MERKLE_MEMBER_IDENTIFIER`].
#[must_use]
pub fn build_admit_ct_merkle_settings_params(
    overrides: AdmitCtMerkleSettingsParamsOverrides,
) -> AdmitCtMerkleSettingsParams {
    AdmitCtMerkleSettingsParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CT_MERKLE_MEMBER_IDENTIFIER),
    }
}

/// Optional field overrides for [`build_ct_merkle_settings_constructor_params`] and [`build_ct_merkle_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleSettingsConstructorParamsOverrides {
    /// Optional replacement raw JSON settings document (defaults to `{}`).
    pub raw_settings: Option<serde_json::Value>,
}

/// Builds a valid [`CtMerkleSettingsConstructorParams`] defaulting to an empty JSON object (`{}`).
#[must_use]
pub fn build_ct_merkle_settings_constructor_params(
    overrides: CtMerkleSettingsConstructorParamsOverrides,
) -> CtMerkleSettingsConstructorParams {
    CtMerkleSettingsConstructorParams {
        raw_settings: overrides
            .raw_settings
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new())),
    }
}

/// Builds a real [`CtMerkleSettings`] via [`CtMerkleSettings::try_new`].
#[must_use]
pub fn build_ct_merkle_settings(
    overrides: CtMerkleSettingsConstructorParamsOverrides,
) -> CtMerkleSettings {
    CtMerkleSettings::try_new(build_ct_merkle_settings_constructor_params(overrides))
        .expect("empty JSON object settings construct a valid CtMerkleSettings")
}

/// Optional field overrides for [`build_admit_ct_merkle_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsSuccessReturnOverrides {
    /// Optional replacement [`CtMerkleSettings`] token.
    pub settings: Option<CtMerkleSettings>,
}

/// Builds a valid [`AdmitCtMerkleSettingsSuccessReturn`].
#[must_use]
pub fn build_admit_ct_merkle_settings_success_return(
    overrides: AdmitCtMerkleSettingsSuccessReturnOverrides,
) -> AdmitCtMerkleSettingsSuccessReturn {
    AdmitCtMerkleSettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ct_merkle_json_kind_name_error_constructor_params`] and
/// [`build_ct_merkle_json_kind_name_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleJsonKindNameErrorConstructorParamsOverrides {
    /// Optional replacement unrecognized boundary spelling (defaults to `"object"`).
    pub unrecognized_name: Option<String>,
}

/// Builds a valid [`CtMerkleJsonKindNameErrorConstructorParams`] defaulting to `"object"`.
#[must_use]
pub fn build_ct_merkle_json_kind_name_error_constructor_params(
    overrides: CtMerkleJsonKindNameErrorConstructorParamsOverrides,
) -> CtMerkleJsonKindNameErrorConstructorParams {
    CtMerkleJsonKindNameErrorConstructorParams {
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| String::from("object")),
    }
}

/// Builds a real [`CtMerkleJsonKindNameError`] via [`CtMerkleJsonKindNameError::new`].
#[must_use]
pub fn build_ct_merkle_json_kind_name_error(
    overrides: CtMerkleJsonKindNameErrorConstructorParamsOverrides,
) -> CtMerkleJsonKindNameError {
    CtMerkleJsonKindNameError::new(build_ct_merkle_json_kind_name_error_constructor_params(
        overrides,
    ))
}

/// Corruption parameters for [`invalidate_ct_merkle_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleSettingsConstructorParamsCorruptions {
    /// Optional non-object JSON payload replacing `{}` outright.
    pub non_object_value: Option<serde_json::Value>,
    /// Optional extra key/value pairs inserted into `{}` when `non_object_value` is `None`.
    pub extra_keys: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces an untrusted [`serde_json::Value`] settings payload by returning `non_object_value` when supplied or
/// starting from `{}` and inserting every `(key, value)` entry from `extra_keys`.
#[must_use]
pub fn invalidate_ct_merkle_settings_constructor_params(
    corruptions: CtMerkleSettingsConstructorParamsCorruptions,
) -> serde_json::Value {
    if let Some(non_object_value) = corruptions.non_object_value {
        return non_object_value;
    }
    let mut object = serde_json::Map::new();
    if let Some(extra_keys) = corruptions.extra_keys {
        for (key, value) in extra_keys {
            object.insert(key, value);
        }
    }
    serde_json::Value::Object(object)
}

/// Standalone function mock implementing [`super::AdmitCtMerkleSettingsFn`] with zero extra parameters.
pub fn mock_admit_ct_merkle_settings(
    _deps: &AdmitCtMerkleSettingsDeps,
    _params: AdmitCtMerkleSettingsParams,
    _payload: serde_json::Value,
) -> AdmitCtMerkleSettingsReturn {
    Ok(build_admit_ct_merkle_settings_success_return(
        AdmitCtMerkleSettingsSuccessReturnOverrides::default(),
    ))
}

fn arb_unexpected_key_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        "[a-z0-9_]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}\\u{4E00}-\\u{4E20}]{1,12}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_arbitrary_json_property_value() -> BoxedStrategy<serde_json::Value> {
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

/// Shrinking malformed-settings `proptest` strategy composing every [`super::CtMerkleNonObjectJsonKind`] JSON
/// payload variant and non-empty JSON objects (`1..=32` keys, including empty-string keys, Unicode keys, nested
/// containers, and key counts above [`MAX_REPORTED_UNEXPECTED_SETTING_KEYS`]).
pub fn arb_malformed_ct_merkle_settings_json() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        prop_oneof![
            any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
            any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        ],
        any::<String>().prop_map(serde_json::Value::String),
        collection::vec(arb_arbitrary_json_property_value(), 0..=8)
            .prop_map(serde_json::Value::Array),
        collection::btree_map(
            arb_unexpected_key_name(),
            arb_arbitrary_json_property_value(),
            1..=MAX_REPORTED_UNEXPECTED_SETTING_KEYS,
        )
        .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
        collection::btree_map(
            arb_unexpected_key_name(),
            arb_arbitrary_json_property_value(),
            (MAX_REPORTED_UNEXPECTED_SETTING_KEYS + 1)..=32,
        )
        .prop_map(|entries| serde_json::Value::Object(entries.into_iter().collect())),
    ]
    .boxed()
}
