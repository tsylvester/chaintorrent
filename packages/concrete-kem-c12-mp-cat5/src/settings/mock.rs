//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, untrusted-document constructor-params invalidator, seeded `proptest` malformed settings-document generator, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use kem_port::declaration::KemIdentifier;
use proptest::prop_oneof;
use proptest::strategy::{BoxedStrategy, Just, Strategy};

use super::interface::{
    AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams, AdmitC12MpCat5SettingsReturn,
    AdmitC12MpCat5SettingsSuccessReturn, C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings,
    C12MpCat5SettingsConstructorParams,
};

/// Optional field overrides for [`build_c12_mp_cat5_settings_constructor_params`] and [`build_c12_mp_cat5_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCat5SettingsConstructorParamsOverrides {
    /// Optional replacement `kem-port` member identifier (defaults to [`C12_MP_CAT5_MEMBER_IDENTIFIER`]).
    pub expected_member: Option<KemIdentifier>,
    /// Optional replacement settings JSON document (defaults to an empty JSON object `{}`).
    pub raw_document: Option<serde_json::Value>,
}

/// Builds valid [`C12MpCat5SettingsConstructorParams`] defaulting to `KemIdentifier::C12MpCat5` and `{}`.
#[must_use]
pub fn build_c12_mp_cat5_settings_constructor_params(
    overrides: C12MpCat5SettingsConstructorParamsOverrides,
) -> C12MpCat5SettingsConstructorParams {
    C12MpCat5SettingsConstructorParams {
        expected_member: overrides
            .expected_member
            .unwrap_or(C12_MP_CAT5_MEMBER_IDENTIFIER),
        raw_document: overrides
            .raw_document
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new())),
    }
}

/// Builds a validated [`C12MpCat5Settings`] through [`C12MpCat5Settings::try_new`].
#[must_use]
pub fn build_c12_mp_cat5_settings(
    overrides: C12MpCat5SettingsConstructorParamsOverrides,
) -> C12MpCat5Settings {
    C12MpCat5Settings::try_new(build_c12_mp_cat5_settings_constructor_params(overrides)).expect(
        "built C12MpCat5SettingsConstructorParams satisfy C12MpCat5Settings zero-setting admission",
    )
}

/// Optional field overrides for [`build_admit_c12_mp_cat5_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsDepsOverrides {}

/// Builds valid [`AdmitC12MpCat5SettingsDeps`].
#[must_use]
pub const fn build_admit_c12_mp_cat5_settings_deps(
    _overrides: AdmitC12MpCat5SettingsDepsOverrides,
) -> AdmitC12MpCat5SettingsDeps {
    AdmitC12MpCat5SettingsDeps {}
}

/// Optional field overrides for [`build_admit_c12_mp_cat5_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsParamsOverrides {
    /// Optional replacement `kem-port` member identifier (defaults to [`C12_MP_CAT5_MEMBER_IDENTIFIER`]).
    pub expected_member: Option<KemIdentifier>,
}

/// Builds valid [`AdmitC12MpCat5SettingsParams`] defaulting to `KemIdentifier::C12MpCat5`.
#[must_use]
pub fn build_admit_c12_mp_cat5_settings_params(
    overrides: AdmitC12MpCat5SettingsParamsOverrides,
) -> AdmitC12MpCat5SettingsParams {
    AdmitC12MpCat5SettingsParams {
        expected_member: overrides
            .expected_member
            .unwrap_or(C12_MP_CAT5_MEMBER_IDENTIFIER),
    }
}

/// Optional field overrides for [`build_admit_c12_mp_cat5_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsSuccessReturnOverrides {
    /// Optional replacement [`C12MpCat5Settings`].
    pub settings: Option<C12MpCat5Settings>,
}

/// Builds a valid [`AdmitC12MpCat5SettingsSuccessReturn`].
#[must_use]
pub fn build_admit_c12_mp_cat5_settings_success_return(
    overrides: AdmitC12MpCat5SettingsSuccessReturnOverrides,
) -> AdmitC12MpCat5SettingsSuccessReturn {
    AdmitC12MpCat5SettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_c12_mp_cat5_settings(C12MpCat5SettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Untrusted settings-document corruptions for [`invalidate_c12_mp_cat5_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCat5SettingsConstructorParamsCorruptions {
    /// Optional replacement raw JSON value (for example `Null`, `Bool`, `Number`, `String`, or `Array`).
    pub raw_document: Option<serde_json::Value>,
    /// Optional unexpected configuration key-value entries injected into the built empty settings JSON object when `raw_document` is `None`.
    pub unexpected_keys: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Produces a corrupted untrusted settings `serde_json::Value` from [`build_c12_mp_cat5_settings_constructor_params`].
#[must_use]
pub fn invalidate_c12_mp_cat5_settings_constructor_params(
    corruptions: C12MpCat5SettingsConstructorParamsCorruptions,
) -> serde_json::Value {
    if let Some(raw_document) = corruptions.raw_document {
        return raw_document;
    }
    let mut document = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides::default(),
    )
    .raw_document;
    if let Some(unexpected_keys) = corruptions.unexpected_keys {
        let fields = document
            .as_object_mut()
            .expect("built C12MpCat5SettingsConstructorParams raw_document is a JSON object");
        for (key, value) in unexpected_keys {
            fields.insert(key, value);
        }
    }
    document
}

/// Seeded `proptest` strategy emitting malformed settings JSON documents (`Null`, `Bool`, `Number`, `String`, `Array`, and non-empty `Object` values up to and exceeding [`super::MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS`]) that zero-setting admission must refuse.
pub fn malformed_c12_mp_cat5_settings_document_strategy() -> BoxedStrategy<serde_json::Value> {
    let leaf_value = prop_oneof![
        Just(serde_json::Value::Null),
        proptest::bool::ANY.prop_map(serde_json::Value::Bool),
        proptest::num::i64::ANY
            .prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        "[a-zA-Z0-9_:-]{0,32}".prop_map(serde_json::Value::String),
    ];

    prop_oneof![
        Just(serde_json::Value::Null),
        proptest::bool::ANY.prop_map(serde_json::Value::Bool),
        proptest::num::i64::ANY
            .prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        "[a-zA-Z0-9_{}: -]{0,48}".prop_map(serde_json::Value::String),
        proptest::collection::vec(leaf_value.clone(), 0..=8).prop_map(serde_json::Value::Array),
        proptest::collection::btree_map("[a-z0-9_]{1,24}", leaf_value.clone(), 1..=16).prop_map(
            |entries| {
                let object: serde_json::Map<String, serde_json::Value> =
                    entries.into_iter().collect();
                serde_json::Value::Object(object)
            }
        ),
        proptest::collection::btree_map("[a-z0-9_]{2,24}", leaf_value, 17..=36).prop_map(
            |entries| {
                let object: serde_json::Map<String, serde_json::Value> =
                    entries.into_iter().collect();
                serde_json::Value::Object(object)
            }
        ),
    ]
    .boxed()
}

/// Standalone function mock matching [`super::AdmitC12MpCat5SettingsFn`].
pub fn mock_admit_c12_mp_cat5_settings(
    _deps: &AdmitC12MpCat5SettingsDeps,
    _params: AdmitC12MpCat5SettingsParams,
    _payload: serde_json::Value,
) -> AdmitC12MpCat5SettingsReturn {
    Ok(build_admit_c12_mp_cat5_settings_success_return(
        AdmitC12MpCat5SettingsSuccessReturnOverrides::default(),
    ))
}
