//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders, standalone function mock, valid empty-object JSON builder, closed-set [`MalformedSettingsDocumentKind`], per-failure-class invalidators, persisted regression fixtures, and deterministic shrinking `proptest` malformed-settings generators for [`super`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsFn,
    AdmitSchnorrBls12_381ArkworksSettingsParams, AdmitSchnorrBls12_381ArkworksSettingsReturn,
    SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsPayload,
};

/// Closed-set malformed configuration fault kind enumerating every non-object JSON kind and extra-key object shape refused by [`super::admit_schnorr_bls12_381_arkworks_settings`] (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MalformedSettingsDocumentKind {
    /// JSON `null` literal refused without null-to-object coercion (`"null_literal"`).
    NullLiteral,
    /// JSON boolean scalar (`"bool_flag"`).
    BoolFlag,
    /// JSON numeric scalar (`"number_datum"`).
    NumberDatum,
    /// JSON string scalar (`"string_atom"`).
    StringAtom,
    /// JSON array container (`"array_sequence"`).
    ArraySequence,
    /// JSON object carrying exactly one non-empty unexpected key (`"single_property"`).
    SingleProperty,
    /// JSON object carrying two or more unexpected keys (`"multiple_entries"`).
    MultipleEntries,
    /// JSON object carrying an unexpected key whose value is a nested JSON object (`"nested_subtree"`).
    NestedSubtree,
    /// JSON object carrying a secret-shaped unexpected key and sentinel secret value (`"secret_field"`).
    SecretField,
    /// JSON object carrying an empty-string (`""`) unexpected key (`"blank_key"`).
    BlankKey,
}

impl MalformedSettingsDocumentKind {
    /// Complete ordered array of all `10` closed [`MalformedSettingsDocumentKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::NullLiteral,
        Self::BoolFlag,
        Self::NumberDatum,
        Self::StringAtom,
        Self::ArraySequence,
        Self::SingleProperty,
        Self::MultipleEntries,
        Self::NestedSubtree,
        Self::SecretField,
        Self::BlankKey,
    ];

    /// Total canonical lowercase snake-case spelling for this closed malformed-settings fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NullLiteral => "null_literal",
            Self::BoolFlag => "bool_flag",
            Self::NumberDatum => "number_datum",
            Self::StringAtom => "string_atom",
            Self::ArraySequence => "array_sequence",
            Self::SingleProperty => "single_property",
            Self::MultipleEntries => "multiple_entries",
            Self::NestedSubtree => "nested_subtree",
            Self::SecretField => "secret_field",
            Self::BlankKey => "blank_key",
        }
    }
}

/// Persisted reduced regression fixture replayed ahead of fresh deterministic seeded malformed-settings samples (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MalformedSettingsRegressionFixture {
    /// Stable diagnostic fixture identifier.
    pub name: &'static str,
    /// Closed fault category exercised by `raw_json_bytes`.
    pub kind: MalformedSettingsDocumentKind,
    /// Persisted UTF-8 JSON bytes representing a reduced failing configuration document.
    pub raw_json_bytes: &'static [u8],
}

/// Persisted regression corpus covering every [`MalformedSettingsDocumentKind`] variant, replayed ahead of fresh seeded cases (`CR-09`).
pub const MALFORMED_SETTINGS_REGRESSION_CORPUS: &[MalformedSettingsRegressionFixture] = &[
    MalformedSettingsRegressionFixture {
        name: "null_literal_document",
        kind: MalformedSettingsDocumentKind::NullLiteral,
        raw_json_bytes: b"null",
    },
    MalformedSettingsRegressionFixture {
        name: "bool_flag_document",
        kind: MalformedSettingsDocumentKind::BoolFlag,
        raw_json_bytes: b"true",
    },
    MalformedSettingsRegressionFixture {
        name: "number_datum_document",
        kind: MalformedSettingsDocumentKind::NumberDatum,
        raw_json_bytes: b"381",
    },
    MalformedSettingsRegressionFixture {
        name: "string_atom_document",
        kind: MalformedSettingsDocumentKind::StringAtom,
        raw_json_bytes: br#""SENTINEL_SECRET_STRING_ATOM""#,
    },
    MalformedSettingsRegressionFixture {
        name: "array_sequence_document",
        kind: MalformedSettingsDocumentKind::ArraySequence,
        raw_json_bytes: br#"[{"nested_secret":"SENTINEL_ARRAY_SECRET"}]"#,
    },
    MalformedSettingsRegressionFixture {
        name: "single_property_with_null_value",
        kind: MalformedSettingsDocumentKind::SingleProperty,
        raw_json_bytes: br#"{"curve_override":null}"#,
    },
    MalformedSettingsRegressionFixture {
        name: "multiple_entries_unsorted_with_secret_values",
        kind: MalformedSettingsDocumentKind::MultipleEntries,
        raw_json_bytes: br#"{"zeta_key":"SENTINEL_ZETA_SECRET","alpha_key":"SENTINEL_ALPHA_SECRET","mid_key":42}"#,
    },
    MalformedSettingsRegressionFixture {
        name: "nested_subtree_with_secret_leaf",
        kind: MalformedSettingsDocumentKind::NestedSubtree,
        raw_json_bytes: br#"{"arkworks_opts":{"scalar_seed":"SENTINEL_NESTED_SECRET"}}"#,
    },
    MalformedSettingsRegressionFixture {
        name: "secret_field_with_private_key_material",
        kind: MalformedSettingsDocumentKind::SecretField,
        raw_json_bytes: br#"{"prover_secret_scalar":"SENTINEL_PRIVATE_SCALAR_HEX_DEAD"}"#,
    },
    MalformedSettingsRegressionFixture {
        name: "blank_key_with_secret_value",
        kind: MalformedSettingsDocumentKind::BlankKey,
        raw_json_bytes: br#"{"":"SENTINEL_BLANK_KEY_SECRET"}"#,
    },
];

/// Paired fault category and untrusted JSON configuration document emitted by the malformed-settings generators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedSettingsDocumentCase {
    /// Closed fault category describing how `document` violates the strict zero-setting `{}` contract.
    pub kind: MalformedSettingsDocumentKind,
    /// Untrusted JSON configuration document guaranteed to be refused by [`super::admit_schnorr_bls12_381_arkworks_settings`].
    pub document: serde_json::Value,
}

/// Optional field overrides for [`build_malformed_settings_document_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MalformedSettingsDocumentCaseOverrides {
    /// Optional replacement fault category (defaults to [`MalformedSettingsDocumentKind::SingleProperty`]).
    pub kind: Option<MalformedSettingsDocumentKind>,
    /// Optional replacement untrusted JSON document (defaults to [`invalidate_schnorr_bls12_381_arkworks_settings_document`] for `kind`).
    pub document: Option<serde_json::Value>,
}

/// Named `proptest` strategy alias emitting shrinking [`MalformedSettingsDocumentCase`] values (`CR-09`).
pub type MalformedSettingsDocumentStrategy = BoxedStrategy<MalformedSettingsDocumentCase>;

/// Optional field overrides for [`build_admit_schnorr_bls12_381_arkworks_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitSchnorrBls12_381ArkworksSettingsDeps`].
#[must_use]
pub const fn build_admit_schnorr_bls12_381_arkworks_settings_deps(
    overrides: AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides,
) -> AdmitSchnorrBls12_381ArkworksSettingsDeps {
    let AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides {} = overrides;
    AdmitSchnorrBls12_381ArkworksSettingsDeps {}
}

/// Optional field overrides for [`build_admit_schnorr_bls12_381_arkworks_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitSchnorrBls12_381ArkworksSettingsParams`].
#[must_use]
pub const fn build_admit_schnorr_bls12_381_arkworks_settings_params(
    overrides: AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides,
) -> AdmitSchnorrBls12_381ArkworksSettingsParams {
    let AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides {} = overrides;
    AdmitSchnorrBls12_381ArkworksSettingsParams {}
}

/// Builds a valid empty JSON object (`{}`) configuration document accepted by [`super::admit_schnorr_bls12_381_arkworks_settings`].
#[must_use]
pub fn build_valid_schnorr_bls12_381_arkworks_settings_document() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksSettingsPayloadOverrides {}

/// Builds a narrowed [`SchnorrBls12_381ArkworksSettingsPayload`] through [`SchnorrBls12_381ArkworksSettingsPayload::try_new`] over [`build_valid_schnorr_bls12_381_arkworks_settings_document`].
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_settings_payload(
    overrides: SchnorrBls12_381ArkworksSettingsPayloadOverrides,
) -> SchnorrBls12_381ArkworksSettingsPayload {
    let SchnorrBls12_381ArkworksSettingsPayloadOverrides {} = overrides;
    SchnorrBls12_381ArkworksSettingsPayload::try_new(
        build_valid_schnorr_bls12_381_arkworks_settings_document(),
    )
    .expect("empty JSON object {} must be admitted as SchnorrBls12_381ArkworksSettingsPayload")
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksSettingsOverrides {
    /// Optional replacement narrowed [`SchnorrBls12_381ArkworksSettingsPayload`].
    pub payload: Option<SchnorrBls12_381ArkworksSettingsPayload>,
}

/// Builds an admitted [`SchnorrBls12_381ArkworksSettings`] through [`SchnorrBls12_381ArkworksSettings::from_payload`].
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_settings(
    overrides: SchnorrBls12_381ArkworksSettingsOverrides,
) -> SchnorrBls12_381ArkworksSettings {
    let payload = overrides.payload.unwrap_or_else(|| {
        build_schnorr_bls12_381_arkworks_settings_payload(
            SchnorrBls12_381ArkworksSettingsPayloadOverrides::default(),
        )
    });
    SchnorrBls12_381ArkworksSettings::from_payload(payload)
}

/// Standalone function mock matching [`AdmitSchnorrBls12_381ArkworksSettingsFn`] and returning `Ok(build_schnorr_bls12_381_arkworks_settings(Default::default()))`.
pub fn mock_admit_schnorr_bls12_381_arkworks_settings(
    deps: &AdmitSchnorrBls12_381ArkworksSettingsDeps,
    params: AdmitSchnorrBls12_381ArkworksSettingsParams,
    payload: serde_json::Value,
) -> AdmitSchnorrBls12_381ArkworksSettingsReturn {
    let AdmitSchnorrBls12_381ArkworksSettingsDeps {} = *deps;
    let AdmitSchnorrBls12_381ArkworksSettingsParams {} = params;
    drop(payload);
    Ok(build_schnorr_bls12_381_arkworks_settings(
        SchnorrBls12_381ArkworksSettingsOverrides::default(),
    ))
}

const _: AdmitSchnorrBls12_381ArkworksSettingsFn = mock_admit_schnorr_bls12_381_arkworks_settings;

/// Per-failure-class invalidator producing a deterministic malformed [`serde_json::Value`] configuration document for the requested [`MalformedSettingsDocumentKind`].
#[must_use]
pub fn invalidate_schnorr_bls12_381_arkworks_settings_document(
    kind: MalformedSettingsDocumentKind,
) -> serde_json::Value {
    match kind {
        MalformedSettingsDocumentKind::NullLiteral => serde_json::Value::Null,
        MalformedSettingsDocumentKind::BoolFlag => serde_json::Value::Bool(false),
        MalformedSettingsDocumentKind::NumberDatum => {
            serde_json::Value::Number(serde_json::Number::from(381_u64))
        }
        MalformedSettingsDocumentKind::StringAtom => {
            serde_json::Value::String(String::from("SENTINEL_UNTRUSTED_STRING"))
        }
        MalformedSettingsDocumentKind::ArraySequence => {
            serde_json::Value::Array(vec![serde_json::Value::String(String::from(
                "SENTINEL_ARRAY_ENTRY",
            ))])
        }
        MalformedSettingsDocumentKind::SingleProperty => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::from("unexpected_setting"),
                serde_json::Value::String(String::from("SENTINEL_SINGLE_VALUE")),
            );
            serde_json::Value::Object(entries)
        }
        MalformedSettingsDocumentKind::MultipleEntries => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::from("zeta_setting"),
                serde_json::Value::String(String::from("SENTINEL_ZETA_VALUE")),
            );
            entries.insert(String::from("alpha_setting"), serde_json::Value::Null);
            serde_json::Value::Object(entries)
        }
        MalformedSettingsDocumentKind::NestedSubtree => {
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
        MalformedSettingsDocumentKind::SecretField => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::from("secret_witness_seed"),
                serde_json::Value::String(String::from("SENTINEL_SECRET_WITNESS_MATERIAL")),
            );
            serde_json::Value::Object(entries)
        }
        MalformedSettingsDocumentKind::BlankKey => {
            let mut entries = serde_json::Map::new();
            entries.insert(
                String::new(),
                serde_json::Value::String(String::from("SENTINEL_BLANK_KEY_VALUE")),
            );
            serde_json::Value::Object(entries)
        }
    }
}

/// Builds a [`MalformedSettingsDocumentCase`] defaulting to [`MalformedSettingsDocumentKind::SingleProperty`] and its deterministic invalidated document.
#[must_use]
pub fn build_malformed_settings_document_case(
    overrides: MalformedSettingsDocumentCaseOverrides,
) -> MalformedSettingsDocumentCase {
    let kind = overrides
        .kind
        .unwrap_or(MalformedSettingsDocumentKind::SingleProperty);
    let document = overrides
        .document
        .unwrap_or_else(|| invalidate_schnorr_bls12_381_arkworks_settings_document(kind));
    MalformedSettingsDocumentCase { kind, document }
}

/// Decodes every persisted entry in [`MALFORMED_SETTINGS_REGRESSION_CORPUS`] into a [`MalformedSettingsDocumentCase`] for replay ahead of fresh seeded cases.
#[must_use]
pub fn malformed_settings_regression_cases() -> Vec<MalformedSettingsDocumentCase> {
    MALFORMED_SETTINGS_REGRESSION_CORPUS
        .iter()
        .map(|fixture| {
            let document = serde_json::from_slice::<serde_json::Value>(fixture.raw_json_bytes)
                .expect("persisted malformed settings regression fixture must parse as JSON");
            MalformedSettingsDocumentCase {
                kind: fixture.kind,
                document,
            }
        })
        .collect()
}

fn arb_non_empty_key_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::from("entropy_port")),
        Just(String::from("hashing_port")),
        Just(String::from("kem_port")),
        Just(String::from("envelope_port")),
        Just(String::from("curve")),
        Just(String::from("timeout_ms")),
        "[a-zA-Z0-9_.-]{1,24}",
        "[\\u{00A0}-\\u{024F}\\u{0370}-\\u{03FF}]{1,12}",
    ]
    .boxed()
}

fn arb_secret_shaped_key_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::from("secret_scalar")),
        Just(String::from("private_key")),
        Just(String::from("witness_seed")),
        Just(String::from("api_token")),
        Just(String::from("signing_secret")),
    ]
    .boxed()
}

fn arb_secret_sentinel_value() -> BoxedStrategy<serde_json::Value> {
    "[A-Za-z0-9_-]{4,24}"
        .prop_map(|suffix| serde_json::Value::String(format!("SENTINEL_SECRET_{suffix}")))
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

/// Returns a deterministic shrinking `proptest` strategy emitting [`MalformedSettingsDocumentCase`] values for one [`MalformedSettingsDocumentKind`] variant.
pub fn malformed_settings_document_strategy_for_kind(
    kind: MalformedSettingsDocumentKind,
) -> MalformedSettingsDocumentStrategy {
    match kind {
        MalformedSettingsDocumentKind::NullLiteral => Just(MalformedSettingsDocumentCase {
            kind,
            document: serde_json::Value::Null,
        })
        .boxed(),
        MalformedSettingsDocumentKind::BoolFlag => any::<bool>()
            .prop_map(move |flag| MalformedSettingsDocumentCase {
                kind,
                document: serde_json::Value::Bool(flag),
            })
            .boxed(),
        MalformedSettingsDocumentKind::NumberDatum => prop_oneof![
            any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
            any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        ]
        .prop_map(move |document| MalformedSettingsDocumentCase { kind, document })
        .boxed(),
        MalformedSettingsDocumentKind::StringAtom => "[A-Za-z0-9_{}:.-]{0,40}"
            .prop_map(move |text| MalformedSettingsDocumentCase {
                kind,
                document: serde_json::Value::String(text),
            })
            .boxed(),
        MalformedSettingsDocumentKind::ArraySequence => {
            collection::vec(arb_json_leaf_value(), 0..=4)
                .prop_map(move |items| MalformedSettingsDocumentCase {
                    kind,
                    document: serde_json::Value::Array(items),
                })
                .boxed()
        }
        MalformedSettingsDocumentKind::SingleProperty => {
            (arb_non_empty_key_name(), arb_json_leaf_value())
                .prop_map(move |(key, value)| {
                    let mut entries = serde_json::Map::new();
                    entries.insert(key, value);
                    MalformedSettingsDocumentCase {
                        kind,
                        document: serde_json::Value::Object(entries),
                    }
                })
                .boxed()
        }
        MalformedSettingsDocumentKind::MultipleEntries => {
            collection::btree_map(arb_non_empty_key_name(), arb_json_leaf_value(), 2..=6)
                .prop_map(move |pairs| {
                    let mut entries = serde_json::Map::new();
                    for (key, value) in pairs {
                        entries.insert(key, value);
                    }
                    MalformedSettingsDocumentCase {
                        kind,
                        document: serde_json::Value::Object(entries),
                    }
                })
                .boxed()
        }
        MalformedSettingsDocumentKind::NestedSubtree => (
            arb_non_empty_key_name(),
            arb_non_empty_key_name(),
            arb_json_leaf_value(),
        )
            .prop_map(move |(outer_key, inner_key, leaf_value)| {
                let mut inner = serde_json::Map::new();
                inner.insert(inner_key, leaf_value);
                let mut outer = serde_json::Map::new();
                outer.insert(outer_key, serde_json::Value::Object(inner));
                MalformedSettingsDocumentCase {
                    kind,
                    document: serde_json::Value::Object(outer),
                }
            })
            .boxed(),
        MalformedSettingsDocumentKind::SecretField => {
            (arb_secret_shaped_key_name(), arb_secret_sentinel_value())
                .prop_map(move |(key, value)| {
                    let mut entries = serde_json::Map::new();
                    entries.insert(key, value);
                    MalformedSettingsDocumentCase {
                        kind,
                        document: serde_json::Value::Object(entries),
                    }
                })
                .boxed()
        }
        MalformedSettingsDocumentKind::BlankKey => arb_json_leaf_value()
            .prop_map(move |value| {
                let mut entries = serde_json::Map::new();
                entries.insert(String::new(), value);
                MalformedSettingsDocumentCase {
                    kind,
                    document: serde_json::Value::Object(entries),
                }
            })
            .boxed(),
    }
}

/// Returns a deterministic shrinking `proptest` strategy spanning every [`MalformedSettingsDocumentKind`] variant (`CR-09`).
pub fn arb_malformed_schnorr_bls12_381_arkworks_settings_document()
-> MalformedSettingsDocumentStrategy {
    prop_oneof![
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::NullLiteral),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::BoolFlag),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::NumberDatum),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::StringAtom),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::ArraySequence),
        malformed_settings_document_strategy_for_kind(
            MalformedSettingsDocumentKind::SingleProperty
        ),
        malformed_settings_document_strategy_for_kind(
            MalformedSettingsDocumentKind::MultipleEntries
        ),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::NestedSubtree),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::SecretField),
        malformed_settings_document_strategy_for_kind(MalformedSettingsDocumentKind::BlankKey),
    ]
    .boxed()
}
