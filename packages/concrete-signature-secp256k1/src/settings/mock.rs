//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, untrusted-intake invalidator, standalone function mock, and shrinking malformed-settings `proptest` generator for [`super`] (`CR-03`, `X33`).

use std::collections::BTreeMap;

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};

use super::interface::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsFn, AdmitSecp256k1SettingsParams,
    AdmitSecp256k1SettingsReturn, AdmitSecp256k1SettingsSuccessReturn,
    MAX_REPORTED_EXTRA_KEY_BYTES, MAX_REPORTED_EXTRA_KEYS, MalformedSecp256k1SettingsStrategy,
    Secp256k1Settings, Secp256k1SettingsDocument, Secp256k1SettingsFuzzRegressionCase,
};

const DEFAULT_FUZZ_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"entropy_collaborator":"os_entropy","allow_pubkey_recovery":true}"#;

/// Fieldless overrides struct for [`build_admit_secp256k1_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitSecp256k1SettingsDeps`] value.
#[must_use]
pub const fn build_admit_secp256k1_settings_deps(
    overrides: AdmitSecp256k1SettingsDepsOverrides,
) -> AdmitSecp256k1SettingsDeps {
    let AdmitSecp256k1SettingsDepsOverrides {} = overrides;
    AdmitSecp256k1SettingsDeps {}
}

/// Fieldless overrides struct for [`build_admit_secp256k1_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitSecp256k1SettingsParams`] value.
#[must_use]
pub const fn build_admit_secp256k1_settings_params(
    overrides: AdmitSecp256k1SettingsParamsOverrides,
) -> AdmitSecp256k1SettingsParams {
    let AdmitSecp256k1SettingsParamsOverrides {} = overrides;
    AdmitSecp256k1SettingsParams {}
}

/// Fieldless overrides struct for [`build_secp256k1_settings_document`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1SettingsDocumentOverrides {}

/// Builds a valid admitted [`Secp256k1SettingsDocument`] value.
#[must_use]
pub const fn build_secp256k1_settings_document(
    overrides: Secp256k1SettingsDocumentOverrides,
) -> Secp256k1SettingsDocument {
    let Secp256k1SettingsDocumentOverrides {} = overrides;
    Secp256k1SettingsDocument { _admitted: () }
}

/// Fieldless overrides struct for [`build_secp256k1_settings`] preserving the fixed `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None` invariants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1SettingsOverrides {}

/// Builds a valid [`Secp256k1Settings`] value bound to `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None`.
#[must_use]
pub const fn build_secp256k1_settings(overrides: Secp256k1SettingsOverrides) -> Secp256k1Settings {
    let Secp256k1SettingsOverrides {} = overrides;
    Secp256k1Settings {
        member_identifier: SignatureIdentifier::Secp256k1,
        collaborator_set: SignatureCollaboratorSet::None,
    }
}

/// Optional field overrides for [`build_admit_secp256k1_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsSuccessReturnOverrides {
    /// Optional replacement admitted [`Secp256k1Settings`] value.
    pub settings: Option<Secp256k1Settings>,
}

/// Builds a valid [`AdmitSecp256k1SettingsSuccessReturn`] value.
#[must_use]
pub fn build_admit_secp256k1_settings_success_return(
    overrides: AdmitSecp256k1SettingsSuccessReturnOverrides,
) -> AdmitSecp256k1SettingsSuccessReturn {
    AdmitSecp256k1SettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_secp256k1_settings(Secp256k1SettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_secp256k1_settings_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1SettingsFuzzRegressionCaseOverrides {
    /// Optional replacement reduced UTF-8 JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a persisted [`Secp256k1SettingsFuzzRegressionCase`] fixture defaulting to a forbidden extra-key JSON payload.
#[must_use]
pub fn build_secp256k1_settings_fuzz_regression_case(
    overrides: Secp256k1SettingsFuzzRegressionCaseOverrides,
) -> Secp256k1SettingsFuzzRegressionCase {
    Secp256k1SettingsFuzzRegressionCase {
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_FUZZ_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Corruptions applied to the empty-object baseline `{}` by [`invalidate_secp256k1_settings_document`] (`CR-03`, `X33`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Secp256k1SettingsDocumentCorruptions {
    /// Optional replacement untrusted `serde_json::Value` substituting for the empty-object baseline `{}`.
    pub replacement_value: Option<serde_json::Value>,
    /// Optional extra top-level entries inserted into a JSON object document.
    pub extra_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupted untrusted `serde_json::Value` configuration document from the empty-object baseline `{}` without casting (`CR-03`, `X33`).
#[must_use]
pub fn invalidate_secp256k1_settings_document(
    corruptions: Secp256k1SettingsDocumentCorruptions,
) -> serde_json::Value {
    let mut document = corruptions
        .replacement_value
        .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
    if let Some(extra_entries) = corruptions.extra_entries
        && let serde_json::Value::Object(ref mut map) = document
    {
        for (key, value) in extra_entries {
            map.insert(key, value);
        }
    }
    document
}

/// Standalone function mock implementing [`AdmitSecp256k1SettingsFn`] with zero extra parameters and built success defaults.
pub fn mock_admit_secp256k1_settings(
    deps: &AdmitSecp256k1SettingsDeps,
    params: AdmitSecp256k1SettingsParams,
    payload: serde_json::Value,
) -> AdmitSecp256k1SettingsReturn {
    let AdmitSecp256k1SettingsDeps {} = *deps;
    let AdmitSecp256k1SettingsParams {} = params;
    drop(payload);
    Ok(build_admit_secp256k1_settings_success_return(
        AdmitSecp256k1SettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitSecp256k1SettingsFn = mock_admit_secp256k1_settings;

fn arb_forbidden_capability_key() -> proptest::strategy::BoxedStrategy<String> {
    prop_oneof![
        Just("entropy_collaborator".to_owned()),
        Just("random_source".to_owned()),
        Just("enable_pubkey_recovery".to_owned()),
        Just("derive_evm_address".to_owned()),
        Just("pq_key_commitment_rotation".to_owned()),
        Just("chain_pq_migration_authority".to_owned()),
        Just("signature_byte_replay_nullifier".to_owned()),
        Just("rfc6979_extra_entropy".to_owned()),
    ]
    .boxed()
}

fn arb_overlong_multibyte_key() -> proptest::strategy::BoxedStrategy<String> {
    let prefix_min = MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(3);
    let prefix_max = MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(1);
    (
        prefix_min..=prefix_max,
        prop_oneof![Just("\u{00E9}"), Just("\u{4E2D}"), Just("\u{1F680}")],
        1_usize..=5_usize,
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
        MAX_REPORTED_EXTRA_KEY_BYTES.saturating_add(1)
            ..=MAX_REPORTED_EXTRA_KEY_BYTES.saturating_add(48),
        b'a'..=b'z',
    )
        .prop_map(|(len, byte)| String::from(char::from(byte)).repeat(len));

    prop_oneof![
        arb_forbidden_capability_key(),
        arb_overlong_multibyte_key(),
        overlong_ascii,
        Just(String::new()),
        "[a-z0-9_.-]{1,24}",
        any::<String>(),
    ]
    .boxed()
}

fn arb_nested_json_value() -> MalformedSecp256k1SettingsStrategy {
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

/// Shrinking `proptest` generator emitting all five [`super::Secp256k1SettingsNonObjectKind`] variants, single-key and multi-key extra-setting objects (including forbidden capability keys), multi-byte UTF-8 keys exceeding [`MAX_REPORTED_EXTRA_KEY_BYTES`], and objects exceeding [`MAX_REPORTED_EXTRA_KEYS`] keys with nested values (`CR-03`, `X33`).
pub fn arb_malformed_secp256k1_settings() -> MalformedSecp256k1SettingsStrategy {
    let wide_min = MAX_REPORTED_EXTRA_KEYS.saturating_add(1);
    let wide_max = MAX_REPORTED_EXTRA_KEYS.saturating_add(12);

    let single_forbidden =
        (arb_forbidden_capability_key(), arb_nested_json_value()).prop_map(|(key, value)| {
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: None,
                extra_entries: Some(BTreeMap::from([(key, value)])),
            })
        });

    let single_overlong_multibyte = (arb_overlong_multibyte_key(), arb_nested_json_value())
        .prop_map(|(key, value)| {
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: None,
                extra_entries: Some(BTreeMap::from([(key, value)])),
            })
        });

    let multi_key_object =
        collection::btree_map(arb_unexpected_key_name(), arb_nested_json_value(), 2..=6).prop_map(
            |entries| {
                invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                    replacement_value: None,
                    extra_entries: Some(entries),
                })
            },
        );

    let wide_object = (
        wide_min..=wide_max,
        collection::vec(arb_nested_json_value(), wide_max),
    )
        .prop_map(|(count, values)| {
            let mut entries = BTreeMap::new();
            for (index, value) in values.into_iter().take(count).enumerate() {
                entries.insert(format!("extra_setting_{index:03}"), value);
            }
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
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
        single_forbidden,
        single_overlong_multibyte,
        multi_key_object,
        wide_object,
    ]
    .boxed()
}
