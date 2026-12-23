//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders, standalone function mock, valid empty-object JSON builder, closed-set [`MalformedSettingsKind`], persisted regression corpus, and deterministic shrinking `proptest` malformed-settings generators for [`super`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitSettingsDeps, AdmitSettingsFn, AdmitSettingsParams, AdmitSettingsPayload,
    AdmitSettingsReturn, AdmitSettingsSuccessReturn, ElgamalBls12_381ArkworksSettings,
};

/// Closed-set malformed configuration fault kind enumerating every non-object JSON kind and extra-key object shape refused by [`super::admit_settings`] (`CR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MalformedSettingsKind {
    /// JSON `null` literal refused without null-to-object coercion (`"null_literal"`).
    NullLiteral,
    /// JSON boolean scalar (`"bool_flag"`).
    BoolFlag,
    /// JSON numeric scalar (`"number_scalar"`).
    NumberScalar,
    /// JSON string scalar (`"text_payload"`).
    TextPayload,
    /// JSON array container (`"array_items"`).
    ArrayItems,
    /// JSON object carrying exactly one non-empty unexpected key (`"single_property"`).
    SingleProperty,
    /// JSON object carrying two or more unexpected keys (`"many_entries"`).
    ManyEntries,
    /// JSON object carrying at least one unexpected key whose value is a nested JSON object (`"nested_map"`).
    NestedMap,
    /// JSON object carrying an empty-string (`""`) unexpected key (`"blank_key"`).
    BlankKey,
}

impl MalformedSettingsKind {
    /// Complete ordered array of all `9` closed [`MalformedSettingsKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::NullLiteral,
        Self::BoolFlag,
        Self::NumberScalar,
        Self::TextPayload,
        Self::ArrayItems,
        Self::SingleProperty,
        Self::ManyEntries,
        Self::NestedMap,
        Self::BlankKey,
    ];

    /// Total canonical lowercase snake-case spelling for this closed malformed-settings fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NullLiteral => "null_literal",
            Self::BoolFlag => "bool_flag",
            Self::NumberScalar => "number_scalar",
            Self::TextPayload => "text_payload",
            Self::ArrayItems => "array_items",
            Self::SingleProperty => "single_property",
            Self::ManyEntries => "many_entries",
            Self::NestedMap => "nested_map",
            Self::BlankKey => "blank_key",
        }
    }
}

/// Persisted reduced regression fixture entry replayed ahead of newly generated seeded malformed-settings samples (`CR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MalformedSettingsRegressionCase {
    /// Stable diagnostic fixture identifier.
    pub name: &'static str,
    /// Closed fault category exercised by `raw_json_bytes`.
    pub kind: MalformedSettingsKind,
    /// Persisted UTF-8 JSON bytes representing a reduced failing configuration document.
    pub raw_json_bytes: &'static [u8],
}

/// Persisted regression corpus covering every [`MalformedSettingsKind`] variant, replayed before newly generated seeded samples (`CR-04`).
pub const MALFORMED_SETTINGS_REGRESSION_CORPUS: &[MalformedSettingsRegressionCase] = &[
    MalformedSettingsRegressionCase {
        name: "null_literal_document",
        kind: MalformedSettingsKind::NullLiteral,
        raw_json_bytes: b"null",
    },
    MalformedSettingsRegressionCase {
        name: "bool_flag_document",
        kind: MalformedSettingsKind::BoolFlag,
        raw_json_bytes: b"false",
    },
    MalformedSettingsRegressionCase {
        name: "number_scalar_document",
        kind: MalformedSettingsKind::NumberScalar,
        raw_json_bytes: b"381",
    },
    MalformedSettingsRegressionCase {
        name: "text_payload_document",
        kind: MalformedSettingsKind::TextPayload,
        raw_json_bytes: br#""SENTINEL_SECRET_STRING_PAYLOAD""#,
    },
    MalformedSettingsRegressionCase {
        name: "array_items_document",
        kind: MalformedSettingsKind::ArrayItems,
        raw_json_bytes: br#"[{"nested_secret":"SENTINEL_ARRAY_SECRET"}]"#,
    },
    MalformedSettingsRegressionCase {
        name: "single_property_with_null_value",
        kind: MalformedSettingsKind::SingleProperty,
        raw_json_bytes: br#"{"curve_override":null}"#,
    },
    MalformedSettingsRegressionCase {
        name: "many_entries_unsorted_with_secret_values",
        kind: MalformedSettingsKind::ManyEntries,
        raw_json_bytes: br#"{"zeta_key":"SENTINEL_ZETA_SECRET","alpha_key":"SENTINEL_ALPHA_SECRET","mid_key":42}"#,
    },
    MalformedSettingsRegressionCase {
        name: "nested_map_with_secret_leaf",
        kind: MalformedSettingsKind::NestedMap,
        raw_json_bytes: br#"{"arkworks_opts":{"scalar_seed":"SENTINEL_NESTED_SECRET"}}"#,
    },
    MalformedSettingsRegressionCase {
        name: "blank_key_with_secret_value",
        kind: MalformedSettingsKind::BlankKey,
        raw_json_bytes: br#"{"":"SENTINEL_BLANK_KEY_SECRET"}"#,
    },
];

/// Paired fault category and untrusted JSON configuration document emitted by the malformed-settings generators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedSettingsSample {
    /// Closed fault category describing how `document` violates the zero-setting `{}` contract.
    pub kind: MalformedSettingsKind,
    /// Untrusted JSON configuration document guaranteed to be refused by [`super::admit_settings`].
    pub document: serde_json::Value,
}

/// Optional field overrides for [`build_malformed_settings_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedSettingsSampleOverrides {
    /// Optional replacement fault category (defaults to [`MalformedSettingsKind::SingleProperty`]).
    pub kind: Option<MalformedSettingsKind>,
    /// Optional replacement untrusted JSON document (defaults to [`invalidate_settings_document`] for `kind`).
    pub document: Option<serde_json::Value>,
}

/// Named `proptest` strategy alias emitting shrinking [`MalformedSettingsSample`] values.
pub type MalformedSettingsStrategy = BoxedStrategy<MalformedSettingsSample>;

/// Optional field overrides for [`build_admit_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsDeps`].
#[must_use]
pub const fn build_admit_settings_deps(overrides: AdmitSettingsDepsOverrides) -> AdmitSettingsDeps {
    let AdmitSettingsDepsOverrides {} = overrides;
    AdmitSettingsDeps {}
}

/// Optional field overrides for [`build_admit_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitSettingsParams`].
#[must_use]
pub const fn build_admit_settings_params(
    overrides: AdmitSettingsParamsOverrides,
) -> AdmitSettingsParams {
    let AdmitSettingsParamsOverrides {} = overrides;
    AdmitSettingsParams {}
}

/// Builds a valid empty JSON object (`{}`) configuration document accepted by [`super::admit_settings`].
#[must_use]
pub fn build_valid_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Optional field overrides for [`build_admit_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsPayloadOverrides {}

/// Builds a validated [`AdmitSettingsPayload`] through [`AdmitSettingsPayload::try_from_value`] over [`build_valid_settings_document`].
#[must_use]
pub fn build_admit_settings_payload(
    overrides: AdmitSettingsPayloadOverrides,
) -> AdmitSettingsPayload {
    let AdmitSettingsPayloadOverrides {} = overrides;
    AdmitSettingsPayload::try_from_value(build_valid_settings_document())
        .expect("empty JSON object {} must be admitted as AdmitSettingsPayload")
}

/// Optional field overrides for [`build_elgamal_bls12_381_arkworks_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381ArkworksSettingsOverrides {}

/// Builds a validated [`ElgamalBls12_381ArkworksSettings`] through [`super::admit_settings`] over [`build_valid_settings_document`].
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_settings(
    overrides: ElgamalBls12_381ArkworksSettingsOverrides,
) -> ElgamalBls12_381ArkworksSettings {
    let ElgamalBls12_381ArkworksSettingsOverrides {} = overrides;
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    super::admit_settings(&deps, params, build_valid_settings_document())
        .expect("empty JSON object {} must be admitted by admit_settings")
        .settings
}

/// Optional field overrides for [`build_admit_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsSuccessReturnOverrides {
    /// Optional replacement validated [`ElgamalBls12_381ArkworksSettings`].
    pub settings: Option<ElgamalBls12_381ArkworksSettings>,
}

/// Builds a valid [`AdmitSettingsSuccessReturn`] defaulting to [`build_elgamal_bls12_381_arkworks_settings`].
#[must_use]
pub fn build_admit_settings_success_return(
    overrides: AdmitSettingsSuccessReturnOverrides,
) -> AdmitSettingsSuccessReturn {
    AdmitSettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_elgamal_bls12_381_arkworks_settings(
                ElgamalBls12_381ArkworksSettingsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`AdmitSettingsFn`] and returning `Ok(build_admit_settings_success_return(Default::default()))`.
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

/// Produces a deterministic malformed [`serde_json::Value`] settings document for the requested [`MalformedSettingsKind`].
#[must_use]
pub fn invalidate_settings_document(kind: MalformedSettingsKind) -> serde_json::Value {
    match kind {
        MalformedSettingsKind::NullLiteral => serde_json::Value::Null,
        MalformedSettingsKind::BoolFlag => serde_json::Value::Bool(true),
        MalformedSettingsKind::NumberScalar => {
            serde_json::Value::Number(serde_json::Number::from(381_u64))
        }
        MalformedSettingsKind::TextPayload => {
            serde_json::Value::String(String::from("SENTINEL_UNTRUSTED_TEXT"))
        }
        MalformedSettingsKind::ArrayItems => {
            serde_json::Value::Array(vec![serde_json::Value::String(String::from(
                "SENTINEL_ARRAY_ITEM",
            ))])
        }
        MalformedSettingsKind::SingleProperty => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::from("unexpected_setting"),
                serde_json::Value::String(String::from("SENTINEL_SINGLE_VALUE")),
            );
            serde_json::Value::Object(entries)
        }
        MalformedSettingsKind::ManyEntries => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::from("zeta_setting"),
                serde_json::Value::String(String::from("SENTINEL_ZETA_VALUE")),
            );
            entries.insert(String::from("alpha_setting"), serde_json::Value::Null);
            serde_json::Value::Object(entries)
        }
        MalformedSettingsKind::NestedMap => {
            let mut inner = serde_json::Map::new();
            inner.insert(
                String::from("inner_key"),
                serde_json::Value::String(String::from("SENTINEL_NESTED_VALUE")),
            );
            let mut outer = serde_json::Map::new();
            outer.insert(
                String::from("nested_group"),
                serde_json::Value::Object(inner),
            );
            serde_json::Value::Object(outer)
        }
        MalformedSettingsKind::BlankKey => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::new(),
                serde_json::Value::String(String::from("SENTINEL_BLANK_KEY_VALUE")),
            );
            serde_json::Value::Object(entries)
        }
    }
}

/// Builds a [`MalformedSettingsSample`] defaulting to [`MalformedSettingsKind::SingleProperty`] and its deterministic invalidated document.
#[must_use]
pub fn build_malformed_settings_sample(
    overrides: MalformedSettingsSampleOverrides,
) -> MalformedSettingsSample {
    let kind = overrides
        .kind
        .unwrap_or(MalformedSettingsKind::SingleProperty);
    let document = overrides
        .document
        .unwrap_or_else(|| invalidate_settings_document(kind));
    MalformedSettingsSample { kind, document }
}

/// Decodes every persisted entry in [`MALFORMED_SETTINGS_REGRESSION_CORPUS`] into a [`MalformedSettingsSample`] for replay ahead of newly generated seeded samples.
#[must_use]
pub fn malformed_settings_regression_samples() -> Vec<MalformedSettingsSample> {
    MALFORMED_SETTINGS_REGRESSION_CORPUS
        .iter()
        .map(|case| {
            let document = serde_json::from_slice::<serde_json::Value>(case.raw_json_bytes)
                .expect("persisted malformed settings regression corpus entry must parse as JSON");
            MalformedSettingsSample {
                kind: case.kind,
                document,
            }
        })
        .collect()
}

fn arb_non_empty_key_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::from("entropy_port")),
        Just(String::from("hashing_port")),
        Just(String::from("curve")),
        Just(String::from("timeout_ms")),
        Just(String::from("secret_scalar")),
        "[a-zA-Z0-9_.-]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}]{1,12}",
    ]
    .boxed()
}

fn arb_json_leaf_value() -> BoxedStrategy<serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[A-Za-z0-9_{}:.-]{0,32}".prop_map(serde_json::Value::String),
    ]
    .boxed()
}

/// Returns a deterministic shrinking `proptest` strategy emitting [`MalformedSettingsSample`] values for one [`MalformedSettingsKind`] variant.
pub fn malformed_settings_strategy_for_kind(
    kind: MalformedSettingsKind,
) -> MalformedSettingsStrategy {
    match kind {
        MalformedSettingsKind::NullLiteral => Just(MalformedSettingsSample {
            kind,
            document: serde_json::Value::Null,
        })
        .boxed(),
        MalformedSettingsKind::BoolFlag => any::<bool>()
            .prop_map(move |flag| MalformedSettingsSample {
                kind,
                document: serde_json::Value::Bool(flag),
            })
            .boxed(),
        MalformedSettingsKind::NumberScalar => prop_oneof![
            any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
            any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        ]
        .prop_map(move |document| MalformedSettingsSample { kind, document })
        .boxed(),
        MalformedSettingsKind::TextPayload => "[A-Za-z0-9_{}: .-]{0,48}"
            .prop_map(move |text| MalformedSettingsSample {
                kind,
                document: serde_json::Value::String(text),
            })
            .boxed(),
        MalformedSettingsKind::ArrayItems => collection::vec(arb_json_leaf_value(), 0..=6)
            .prop_map(move |items| MalformedSettingsSample {
                kind,
                document: serde_json::Value::Array(items),
            })
            .boxed(),
        MalformedSettingsKind::SingleProperty => (arb_non_empty_key_name(), arb_json_leaf_value())
            .prop_map(move |(key, value)| {
                let mut entries = serde_json::Map::new();
                entries.insert(key, value);
                MalformedSettingsSample {
                    kind,
                    document: serde_json::Value::Object(entries),
                }
            })
            .boxed(),
        MalformedSettingsKind::ManyEntries => {
            collection::btree_map(arb_non_empty_key_name(), arb_json_leaf_value(), 2..=8)
                .prop_map(move |entries| {
                    let map: serde_json::Map<String, serde_json::Value> =
                        entries.into_iter().collect();
                    MalformedSettingsSample {
                        kind,
                        document: serde_json::Value::Object(map),
                    }
                })
                .boxed()
        }
        MalformedSettingsKind::NestedMap => (
            arb_non_empty_key_name(),
            collection::btree_map(arb_non_empty_key_name(), arb_json_leaf_value(), 0..=4),
            collection::btree_map(arb_non_empty_key_name(), arb_json_leaf_value(), 0..=3),
        )
            .prop_map(move |(outer_key, inner_entries, sibling_entries)| {
                let inner_map: serde_json::Map<String, serde_json::Value> =
                    inner_entries.into_iter().collect();
                let mut outer_map: serde_json::Map<String, serde_json::Value> =
                    sibling_entries.into_iter().collect();
                outer_map.insert(outer_key, serde_json::Value::Object(inner_map));
                MalformedSettingsSample {
                    kind,
                    document: serde_json::Value::Object(outer_map),
                }
            })
            .boxed(),
        MalformedSettingsKind::BlankKey => (
            arb_json_leaf_value(),
            collection::btree_map(arb_non_empty_key_name(), arb_json_leaf_value(), 0..=3),
        )
            .prop_map(move |(blank_value, extra_entries)| {
                let mut map: serde_json::Map<String, serde_json::Value> =
                    extra_entries.into_iter().collect();
                map.insert(String::new(), blank_value);
                MalformedSettingsSample {
                    kind,
                    document: serde_json::Value::Object(map),
                }
            })
            .boxed(),
    }
}

/// Returns a deterministic shrinking `proptest` strategy emitting [`MalformedSettingsSample`] values across every [`MalformedSettingsKind`] variant (`CR-04`).
pub fn arb_malformed_settings_sample() -> MalformedSettingsStrategy {
    prop_oneof![
        malformed_settings_strategy_for_kind(MalformedSettingsKind::NullLiteral),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::BoolFlag),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::NumberScalar),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::TextPayload),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::ArrayItems),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::SingleProperty),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::ManyEntries),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::NestedMap),
        malformed_settings_strategy_for_kind(MalformedSettingsKind::BlankKey),
    ]
    .boxed()
}
