//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, untrusted settings-document invalidator, standalone function mock, persisted malformed-settings regression corpus, and shrinking `proptest` malformed-settings generator for [`super`].

use std::collections::BTreeMap;

use proptest::collection::{btree_map, vec};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};

use super::interface::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsAdmissionDeps,
    Bb1Bls12_381ArkworksSettingsAdmissionParams, Bb1Bls12_381ArkworksSettingsAdmissionReturn,
    Bb1Bls12_381ArkworksZeroSettingsParams,
};

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_zero_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksZeroSettingsParamsOverrides {}

/// Builds a valid fieldless [`Bb1Bls12_381ArkworksZeroSettingsParams`] instance.
#[must_use]
pub const fn build_bb1_bls12_381_arkworks_zero_settings_params(
    overrides: Bb1Bls12_381ArkworksZeroSettingsParamsOverrides,
) -> Bb1Bls12_381ArkworksZeroSettingsParams {
    let Bb1Bls12_381ArkworksZeroSettingsParamsOverrides {} = overrides;
    Bb1Bls12_381ArkworksZeroSettingsParams {}
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettingsOverrides {}

/// Builds a valid admitted [`Bb1Bls12_381ArkworksSettings`] value through [`Bb1Bls12_381ArkworksSettings::new`].
#[must_use]
pub const fn build_bb1_bls12_381_arkworks_settings(
    overrides: Bb1Bls12_381ArkworksSettingsOverrides,
) -> Bb1Bls12_381ArkworksSettings {
    let Bb1Bls12_381ArkworksSettingsOverrides {} = overrides;
    Bb1Bls12_381ArkworksSettings::new(build_bb1_bls12_381_arkworks_zero_settings_params(
        Bb1Bls12_381ArkworksZeroSettingsParamsOverrides {},
    ))
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_settings_admission_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides {}

/// Builds a valid fieldless [`Bb1Bls12_381ArkworksSettingsAdmissionDeps`] instance.
#[must_use]
pub const fn build_bb1_bls12_381_arkworks_settings_admission_deps(
    overrides: Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides,
) -> Bb1Bls12_381ArkworksSettingsAdmissionDeps {
    let Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides {} = overrides;
    Bb1Bls12_381ArkworksSettingsAdmissionDeps {}
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_settings_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides {}

/// Builds a valid fieldless [`Bb1Bls12_381ArkworksSettingsAdmissionParams`] instance.
#[must_use]
pub const fn build_bb1_bls12_381_arkworks_settings_admission_params(
    overrides: Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides,
) -> Bb1Bls12_381ArkworksSettingsAdmissionParams {
    let Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides {} = overrides;
    Bb1Bls12_381ArkworksSettingsAdmissionParams {}
}

/// Standalone function mock matching [`super::Bb1Bls12_381ArkworksSettingsAdmissionFn`] and returning built zero-setting defaults.
pub fn mock_admit_bb1_bls12_381_arkworks_settings(
    deps: &Bb1Bls12_381ArkworksSettingsAdmissionDeps,
    params: Bb1Bls12_381ArkworksSettingsAdmissionParams,
    payload: serde_json::Value,
) -> Bb1Bls12_381ArkworksSettingsAdmissionReturn {
    let Bb1Bls12_381ArkworksSettingsAdmissionDeps {} = *deps;
    let Bb1Bls12_381ArkworksSettingsAdmissionParams {} = params;
    let _ = payload;
    Ok(build_bb1_bls12_381_arkworks_settings(
        Bb1Bls12_381ArkworksSettingsOverrides::default(),
    ))
}

/// Builds the canonical admitted empty JSON object configuration document (`{}`).
#[must_use]
pub fn build_valid_bb1_bls12_381_arkworks_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Targeted corruptions for [`invalidate_bb1_bls12_381_arkworks_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksSettingsCorruptions {
    /// Optional replacement non-object (or custom) root JSON value replacing `{}` outright.
    pub replacement_document: Option<serde_json::Value>,
    /// Optional unexpected configuration key-value entries inserted into `{}` when `replacement_document` is `None`.
    pub unexpected_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupt untrusted settings [`serde_json::Value`] from [`build_valid_bb1_bls12_381_arkworks_settings_document`], defaulting to a single unexpected key when no corruption is specified.
#[must_use]
pub fn invalidate_bb1_bls12_381_arkworks_settings(
    corruptions: Bb1Bls12_381ArkworksSettingsCorruptions,
) -> serde_json::Value {
    if let Some(replacement_document) = corruptions.replacement_document {
        return replacement_document;
    }
    let mut fields = match build_valid_bb1_bls12_381_arkworks_settings_document() {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => serde_json::Map::new(),
    };
    match corruptions.unexpected_entries {
        Some(entries) if !entries.is_empty() => {
            for (key, value) in entries {
                fields.insert(key, value);
            }
        }
        None | Some(_) => {
            fields.insert(
                String::from("unexpected_setting"),
                serde_json::Value::Bool(true),
            );
        }
    }
    serde_json::Value::Object(fields)
}

/// Returns a deterministic persisted corpus of malformed settings JSON documents covering all five [`super::NonObjectJsonValueKind`] variants (`Null`, `Bool`, `Number`, `String`, `Array`) plus single-key, multi-key, empty-key, Unicode-key, and nested-value JSON objects (`CR-08`).
#[must_use]
pub fn malformed_bb1_bls12_381_arkworks_settings_corpus() -> Vec<serde_json::Value> {
    let mut single_key = serde_json::Map::new();
    single_key.insert(
        String::from("curve_override"),
        serde_json::Value::String(String::from("SENTINEL_SECRET_SINGLE_KEY_VALUE")),
    );

    let mut multi_key = serde_json::Map::new();
    multi_key.insert(
        String::from("zeta_secret"),
        serde_json::Value::String(String::from("SENTINEL_SECRET_MULTI_KEY_VALUE")),
    );
    multi_key.insert(String::from("alpha_flag"), serde_json::Value::Bool(true));
    multi_key.insert(
        String::from("mu_count"),
        serde_json::Value::Number(serde_json::Number::from(7_u64)),
    );

    let mut empty_key = serde_json::Map::new();
    empty_key.insert(
        String::new(),
        serde_json::Value::String(String::from("SENTINEL_EMPTY_KEY_VALUE")),
    );

    let mut unicode_key = serde_json::Map::new();
    unicode_key.insert(
        String::from("cl\u{00e9}_\u{1f511}"),
        serde_json::Value::String(String::from("SENTINEL_UNICODE_KEY_VALUE")),
    );
    unicode_key.insert(
        String::from("\u{03b1}\u{03b2}\u{03b3}"),
        serde_json::Value::Null,
    );

    let mut nested_inner = serde_json::Map::new();
    nested_inner.insert(
        String::from("inner_secret"),
        serde_json::Value::String(String::from("SENTINEL_NESTED_OBJECT_SECRET")),
    );
    nested_inner.insert(
        String::from("inner_array"),
        serde_json::Value::Array(vec![
            serde_json::Value::Number(serde_json::Number::from(1_u64)),
            serde_json::Value::Bool(false),
            serde_json::Value::Null,
        ]),
    );
    let mut nested_value = serde_json::Map::new();
    nested_value.insert(
        String::from("nested_section"),
        serde_json::Value::Object(nested_inner),
    );

    vec![
        serde_json::Value::Null,
        serde_json::Value::Bool(false),
        serde_json::Value::Bool(true),
        serde_json::Value::Number(serde_json::Number::from(0_u64)),
        serde_json::Value::Number(serde_json::Number::from(-42_i64)),
        serde_json::Value::String(String::new()),
        serde_json::Value::String(String::from("{}")),
        serde_json::Value::Array(Vec::new()),
        serde_json::Value::Array(vec![
            serde_json::Value::Null,
            serde_json::Value::Object(serde_json::Map::new()),
        ]),
        serde_json::Value::Object(single_key),
        serde_json::Value::Object(multi_key),
        serde_json::Value::Object(empty_key),
        serde_json::Value::Object(unicode_key),
        serde_json::Value::Object(nested_value),
    ]
}

fn arb_bounded_json_leaf() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        "[A-Za-z0-9_.:-]{0,24}".prop_map(serde_json::Value::String),
    ]
    .boxed()
}

fn arb_bounded_json_value() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        arb_bounded_json_leaf(),
        vec(arb_bounded_json_leaf(), 0..=4).prop_map(serde_json::Value::Array),
        btree_map("[a-z0-9_]{0,12}", arb_bounded_json_leaf(), 0..=3).prop_map(|entries| {
            let map: serde_json::Map<String, serde_json::Value> = entries.into_iter().collect();
            serde_json::Value::Object(map)
        }),
    ]
    .boxed()
}

fn arb_unexpected_key_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        "[a-zA-Z0-9_.-]{1,24}",
        prop_oneof![
            Just(String::from("cl\u{00e9}_\u{1f511}")),
            Just(String::from("\u{03b1}\u{03b2}\u{03b3}")),
            Just(String::from("\u{65e5}\u{672c}\u{8a9e}")),
        ],
    ]
    .boxed()
}

/// Deterministic shrinking `proptest` strategy generating bounded malformed settings JSON documents covering all five [`super::NonObjectJsonValueKind`] variants plus single-key, multi-key, empty-key, Unicode-key, and nested-value JSON objects (`CR-08`).
pub fn malformed_bb1_bls12_381_arkworks_settings_strategy() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(serde_json::Number::from(number))),
        "[A-Za-z0-9_{}: .-]{0,32}".prop_map(serde_json::Value::String),
        vec(arb_bounded_json_leaf(), 0..=6).prop_map(serde_json::Value::Array),
        (arb_unexpected_key_name(), arb_bounded_json_value()).prop_map(|(key, value)| {
            let mut map = serde_json::Map::new();
            map.insert(key, value);
            serde_json::Value::Object(map)
        }),
        btree_map(arb_unexpected_key_name(), arb_bounded_json_value(), 2..=6).prop_map(|entries| {
            let map: serde_json::Map<String, serde_json::Value> = entries.into_iter().collect();
            serde_json::Value::Object(map)
        }),
    ]
    .boxed()
}
