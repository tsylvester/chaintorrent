//! Reusable `test-support` builders, untrusted settings-document invalidators, standalone function mock, persisted regression fixtures, and `proptest` malformed-input generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use kdf_port::declaration::KdfIdentifier;
use proptest::collection::{btree_map, vec};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};

use super::interface::{
    AdmitKmac256SettingsDeps, AdmitKmac256SettingsEmptyObjectParams, AdmitKmac256SettingsParams,
    AdmitKmac256SettingsPayload, AdmitKmac256SettingsPayloadConstructorParams,
    AdmitKmac256SettingsReturn, AdmitKmac256SettingsSuccessReturn, KMAC256_MEMBER_IDENTIFIER,
    Kmac256Settings, Kmac256SettingsAdmittedParams, Kmac256SettingsConstructorParams,
    Kmac256SettingsJsonKind,
};

/// Optional field overrides for [`build_admit_kmac256_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitKmac256SettingsDeps`] instance.
#[must_use]
pub const fn build_admit_kmac256_settings_deps(
    overrides: AdmitKmac256SettingsDepsOverrides,
) -> AdmitKmac256SettingsDeps {
    let AdmitKmac256SettingsDepsOverrides {} = overrides;
    AdmitKmac256SettingsDeps {}
}

/// Optional field overrides for [`build_admit_kmac256_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
}

/// Builds a valid [`AdmitKmac256SettingsParams`] instance defaulting to [`KdfIdentifier::Kmac256`].
#[must_use]
pub fn build_admit_kmac256_settings_params(
    overrides: AdmitKmac256SettingsParamsOverrides,
) -> AdmitKmac256SettingsParams {
    AdmitKmac256SettingsParams {
        member: overrides.member.unwrap_or(KMAC256_MEMBER_IDENTIFIER),
    }
}

/// Optional field overrides for [`build_admit_kmac256_settings_empty_object_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsEmptyObjectParamsOverrides {}

/// Builds a valid [`AdmitKmac256SettingsEmptyObjectParams`] instance.
#[must_use]
pub const fn build_admit_kmac256_settings_empty_object_params(
    overrides: AdmitKmac256SettingsEmptyObjectParamsOverrides,
) -> AdmitKmac256SettingsEmptyObjectParams {
    let AdmitKmac256SettingsEmptyObjectParamsOverrides {} = overrides;
    AdmitKmac256SettingsEmptyObjectParams {}
}

/// Optional field overrides for [`build_admit_kmac256_settings_payload_constructor_params`] and [`build_admit_kmac256_settings_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitKmac256SettingsPayloadConstructorParamsOverrides {
    /// Optional replacement JSON configuration document (defaults to an empty JSON object `{}`).
    pub document: Option<serde_json::Value>,
}

/// Builds an [`AdmitKmac256SettingsPayloadConstructorParams`] instance defaulting to an empty JSON object (`{}`).
#[must_use]
pub fn build_admit_kmac256_settings_payload_constructor_params(
    overrides: AdmitKmac256SettingsPayloadConstructorParamsOverrides,
) -> AdmitKmac256SettingsPayloadConstructorParams {
    AdmitKmac256SettingsPayloadConstructorParams {
        document: overrides
            .document
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new())),
    }
}

/// Builds a valid [`AdmitKmac256SettingsPayload`] instance from [`build_admit_kmac256_settings_payload_constructor_params`].
#[must_use]
pub fn build_admit_kmac256_settings_payload(
    overrides: AdmitKmac256SettingsPayloadConstructorParamsOverrides,
) -> AdmitKmac256SettingsPayload {
    AdmitKmac256SettingsPayload::try_new(build_admit_kmac256_settings_payload_constructor_params(
        overrides,
    ))
    .expect(
        "default or caller-supplied valid AdmitKmac256SettingsPayloadConstructorParams represent an empty JSON object",
    )
}

/// Targeted corruptions for [`invalidate_admit_kmac256_settings_payload_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
    /// Optional non-object JSON value replacing `{}` outright.
    pub non_object_document: Option<serde_json::Value>,
    /// Optional unexpected setting key-value entries inserted into `{}` when `non_object_document` is `None`.
    pub unexpected_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] payload document from [`build_admit_kmac256_settings_payload_constructor_params`], defaulting to a single unexpected key when no corruption is specified.
#[must_use]
pub fn invalidate_admit_kmac256_settings_payload_constructor_params(
    corruptions: AdmitKmac256SettingsPayloadConstructorParamsCorruptions,
) -> serde_json::Value {
    if let Some(non_object_document) = corruptions.non_object_document {
        return non_object_document;
    }
    let mut document = build_admit_kmac256_settings_payload_constructor_params(
        AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
    )
    .document;
    let fields = document
        .as_object_mut()
        .expect("built AdmitKmac256SettingsPayloadConstructorParams.document is a JSON object");
    match corruptions.unexpected_entries {
        Some(entries) if !entries.is_empty() => {
            for (key, value) in entries {
                fields.insert(key, value);
            }
        }
        None | Some(_) => {
            fields.insert(
                "unexpected_setting".to_owned(),
                serde_json::Value::Bool(true),
            );
        }
    }
    document
}

/// Optional field overrides for [`build_kmac256_settings_admitted_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256SettingsAdmittedParamsOverrides {
    /// Optional replacement admitted empty-object payload proof.
    pub payload: Option<AdmitKmac256SettingsPayload>,
}

/// Builds a valid [`Kmac256SettingsAdmittedParams`] instance defaulting to [`build_admit_kmac256_settings_payload`].
#[must_use]
pub fn build_kmac256_settings_admitted_params(
    overrides: Kmac256SettingsAdmittedParamsOverrides,
) -> Kmac256SettingsAdmittedParams {
    Kmac256SettingsAdmittedParams {
        payload: overrides.payload.unwrap_or_else(|| {
            build_admit_kmac256_settings_payload(
                AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_kmac256_settings_constructor_params`] and [`build_kmac256_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kmac256SettingsConstructorParamsOverrides {
    /// Optional replacement JSON configuration document (defaults to an empty JSON object `{}`).
    pub document: Option<serde_json::Value>,
}

/// Builds a [`Kmac256SettingsConstructorParams`] instance defaulting to an empty JSON object (`{}`).
#[must_use]
pub fn build_kmac256_settings_constructor_params(
    overrides: Kmac256SettingsConstructorParamsOverrides,
) -> Kmac256SettingsConstructorParams {
    Kmac256SettingsConstructorParams {
        document: overrides
            .document
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new())),
    }
}

/// Builds a valid [`Kmac256Settings`] instance from [`build_kmac256_settings_constructor_params`].
#[must_use]
pub fn build_kmac256_settings(
    overrides: Kmac256SettingsConstructorParamsOverrides,
) -> Kmac256Settings {
    Kmac256Settings::try_new(build_kmac256_settings_constructor_params(overrides)).expect(
        "default or caller-supplied valid Kmac256SettingsConstructorParams represent an empty JSON object",
    )
}

/// Targeted corruptions for [`invalidate_kmac256_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kmac256SettingsConstructorParamsCorruptions {
    /// Optional non-object JSON value replacing `{}` outright.
    pub non_object_document: Option<serde_json::Value>,
    /// Optional unexpected setting key-value entries inserted into `{}` when `non_object_document` is `None`.
    pub unexpected_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] settings document from [`build_kmac256_settings_constructor_params`], defaulting to a single unexpected key when no corruption is specified.
#[must_use]
pub fn invalidate_kmac256_settings_constructor_params(
    corruptions: Kmac256SettingsConstructorParamsCorruptions,
) -> serde_json::Value {
    if let Some(non_object_document) = corruptions.non_object_document {
        return non_object_document;
    }
    let mut document = build_kmac256_settings_constructor_params(
        Kmac256SettingsConstructorParamsOverrides::default(),
    )
    .document;
    let fields = document
        .as_object_mut()
        .expect("built Kmac256SettingsConstructorParams.document is a JSON object");
    match corruptions.unexpected_entries {
        Some(entries) if !entries.is_empty() => {
            for (key, value) in entries {
                fields.insert(key, value);
            }
        }
        None | Some(_) => {
            fields.insert(
                "unexpected_setting".to_owned(),
                serde_json::Value::Bool(true),
            );
        }
    }
    document
}

/// Optional field overrides for [`build_admit_kmac256_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`Kmac256Settings`] record.
    pub settings: Option<Kmac256Settings>,
}

/// Builds a valid [`AdmitKmac256SettingsSuccessReturn`] instance defaulting to [`build_kmac256_settings`].
#[must_use]
pub fn build_admit_kmac256_settings_success_return(
    overrides: AdmitKmac256SettingsSuccessReturnOverrides,
) -> AdmitKmac256SettingsSuccessReturn {
    AdmitKmac256SettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Standalone function mock matching [`super::AdmitKmac256SettingsFn`] and returning built defaults.
pub fn mock_admit_kmac256_settings(
    deps: &AdmitKmac256SettingsDeps,
    params: AdmitKmac256SettingsParams,
    payload: serde_json::Value,
) -> AdmitKmac256SettingsReturn {
    let AdmitKmac256SettingsDeps {} = *deps;
    let _ = (params, payload);
    Ok(build_admit_kmac256_settings_success_return(
        AdmitKmac256SettingsSuccessReturnOverrides::default(),
    ))
}

const MALFORMED_JSON_KIND_NAMES: &[&str] = &[
    "", " ", "object ", " object", "OBJECT", "Object", "null\0", "map", "dict", "integer", "float",
    "boolean",
];

const MALFORMED_JSON_KIND_WIRE_CODES: &[u8] = &[0_u8, 7_u8, 8_u8, 18_u8, 0x7F_u8, 0x80_u8, u8::MAX];

static MALFORMED_SETTINGS_JSON_FIXTURES: LazyLock<Vec<serde_json::Value>> = LazyLock::new(|| {
    let mut single_key_map = serde_json::Map::new();
    single_key_map.insert(
        "customization".to_owned(),
        serde_json::Value::String("SENTINEL_SECRET_CUSTOMIZATION_OVERRIDE".to_owned()),
    );

    let mut multi_key_map = serde_json::Map::new();
    multi_key_map.insert(
        "z_key".to_owned(),
        serde_json::Value::String("SENTINEL_SECRET_KEY_MATERIAL".to_owned()),
    );
    multi_key_map.insert(
        "a_output_bytes".to_owned(),
        serde_json::Value::Number(serde_json::Number::from(64_u64)),
    );

    vec![
        serde_json::Value::Null,
        serde_json::Value::Bool(false),
        serde_json::Value::Bool(true),
        serde_json::Value::Number(serde_json::Number::from(0_u64)),
        serde_json::Value::String("{}".to_owned()),
        serde_json::Value::Array(Vec::new()),
        serde_json::Value::Object(single_key_map),
        serde_json::Value::Object(multi_key_map),
    ]
});

/// Returns persisted minimal regression fixtures of non-object and non-empty-object JSON documents rejected by [`super::admit_kmac256_settings`].
#[must_use]
pub fn malformed_kmac256_settings_json_regression_fixtures() -> &'static [serde_json::Value] {
    MALFORMED_SETTINGS_JSON_FIXTURES.as_slice()
}

/// Returns persisted minimal regression fixtures of unrecognized JSON document-kind spellings rejected by [`Kmac256SettingsJsonKind::try_from_name`].
#[must_use]
pub const fn malformed_json_kind_name_regression_fixtures() -> &'static [&'static str] {
    MALFORMED_JSON_KIND_NAMES
}

/// Returns persisted minimal regression fixtures of invalid `u8` wire codes (`0_u8` and `7_u8..=u8::MAX`) rejected by [`Kmac256SettingsJsonKind::try_from_wire_code`].
#[must_use]
pub const fn malformed_json_kind_wire_code_regression_fixtures() -> &'static [u8] {
    MALFORMED_JSON_KIND_WIRE_CODES
}

fn is_known_json_kind_name(candidate: &str) -> bool {
    Kmac256SettingsJsonKind::ALL
        .iter()
        .any(|kind| kind.name() == candidate)
}

fn arb_json_leaf_value() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[A-Za-z0-9_.-]{0,24}".prop_map(serde_json::Value::String),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy generating malformed `serde_json::Value` documents (all five non-object JSON kinds and non-empty JSON objects) refused by zero-setting `KMAC256` settings admission.
pub fn arb_malformed_kmac256_settings_json() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[A-Za-z0-9_{}:.-]{0,32}".prop_map(serde_json::Value::String),
        vec(arb_json_leaf_value(), 0..=4).prop_map(serde_json::Value::Array),
        btree_map("[a-zA-Z0-9_.-]{0,24}", arb_json_leaf_value(), 1..=6).prop_map(|entries| {
            let map: serde_json::Map<String, serde_json::Value> = entries.into_iter().collect();
            serde_json::Value::Object(map)
        }),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy generating unrecognized JSON document-kind spellings rejected by [`Kmac256SettingsJsonKind::try_from_name`].
pub fn arb_malformed_json_kind_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        "[A-Z][A-Za-z0-9_]{0,24}",
        " [a-z0-9_]{1,16}",
        "[a-z0-9_]{1,16} ",
        "[a-z0-9_.-]{1,24}",
    ]
    .prop_filter(
        "must not match any closed Kmac256SettingsJsonKind spelling",
        |s| !is_known_json_kind_name(s),
    )
    .boxed()
}

/// Shrinking `proptest` strategy generating invalid `u8` wire codes (`0_u8` and `7_u8..=u8::MAX`) rejected by [`Kmac256SettingsJsonKind::try_from_wire_code`].
pub fn arb_malformed_json_kind_wire_code() -> BoxedStrategy<u8> {
    prop_oneof![Just(0_u8), 7_u8..=u8::MAX].boxed()
}
