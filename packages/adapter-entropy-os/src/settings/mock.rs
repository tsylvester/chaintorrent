//! Reusable `test-support` owned-object builders, JSON settings document invalidator, standalone function mock, shrinking `proptest` malformed-settings generators, and deterministic fuzz seed-corpus builder for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use super::interface::{
    AdmitOsEntropySettingsDeps, AdmitOsEntropySettingsParams, AdmitOsEntropySettingsPayload,
    AdmitOsEntropySettingsReturn, AdmitOsEntropySettingsSuccessReturn, OsEntropySettings,
    OsEntropySettingsConstructorParams,
};
pub use super::mock_proptest::{
    OsEntropySettingsFuzzSeedCorpus, OsEntropySettingsFuzzSeedEntry,
    arb_extra_keys_os_entropy_settings_json, arb_invalid_os_entropy_settings_params,
    arb_malformed_os_entropy_settings_json, arb_non_object_os_entropy_settings_json,
    arb_valid_os_entropy_settings_params, build_os_entropy_settings_fuzz_seed_corpus,
};

/// Interior default lower holder draw-width bound (`32`), leaving room below `32` inside `1..=4096` for widening tests.
pub const DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH: usize = 32;

/// Interior default upper holder draw-width bound (`64`), leaving room above `64` inside `1..=4096` for widening tests.
pub const DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH: usize = 64;

/// Optional field overrides for [`build_admit_os_entropy_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitOsEntropySettingsDeps`] instance.
#[must_use]
pub const fn build_admit_os_entropy_settings_deps(
    overrides: AdmitOsEntropySettingsDepsOverrides,
) -> AdmitOsEntropySettingsDeps {
    let AdmitOsEntropySettingsDepsOverrides {} = overrides;
    AdmitOsEntropySettingsDeps {}
}

/// Optional field overrides for [`build_admit_os_entropy_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsParamsOverrides {
    /// Optional replacement inclusive lower holder draw byte length bound.
    pub min_draw_byte_length: Option<usize>,
    /// Optional replacement inclusive upper holder draw byte length bound.
    pub max_draw_byte_length: Option<usize>,
}

/// Builds a valid [`AdmitOsEntropySettingsParams`] instance defaulting to the interior `32..=64` holder interval.
#[must_use]
pub fn build_admit_os_entropy_settings_params(
    overrides: AdmitOsEntropySettingsParamsOverrides,
) -> AdmitOsEntropySettingsParams {
    AdmitOsEntropySettingsParams {
        min_draw_byte_length: overrides
            .min_draw_byte_length
            .unwrap_or(DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH),
        max_draw_byte_length: overrides
            .max_draw_byte_length
            .unwrap_or(DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_admit_os_entropy_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsPayloadOverrides {}

/// Builds a verified zero-key [`AdmitOsEntropySettingsPayload`] instance via [`AdmitOsEntropySettingsPayload::try_from_json`].
#[must_use]
pub fn build_admit_os_entropy_settings_payload(
    overrides: AdmitOsEntropySettingsPayloadOverrides,
) -> AdmitOsEntropySettingsPayload {
    let AdmitOsEntropySettingsPayloadOverrides {} = overrides;
    AdmitOsEntropySettingsPayload::try_from_json(build_valid_os_entropy_settings_json())
        .expect("empty JSON object constructs valid AdmitOsEntropySettingsPayload")
}

/// Optional field overrides for [`build_os_entropy_settings_constructor_params`] and [`build_os_entropy_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OsEntropySettingsConstructorParamsOverrides {
    /// Optional replacement inclusive lower holder draw byte length bound.
    pub min_draw_byte_length: Option<usize>,
    /// Optional replacement inclusive upper holder draw byte length bound.
    pub max_draw_byte_length: Option<usize>,
}

/// Builds valid [`OsEntropySettingsConstructorParams`] defaulting to the interior `32..=64` holder interval.
#[must_use]
pub fn build_os_entropy_settings_constructor_params(
    overrides: OsEntropySettingsConstructorParamsOverrides,
) -> OsEntropySettingsConstructorParams {
    OsEntropySettingsConstructorParams {
        min_draw_byte_length: overrides
            .min_draw_byte_length
            .unwrap_or(DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH),
        max_draw_byte_length: overrides
            .max_draw_byte_length
            .unwrap_or(DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH),
    }
}

/// Builds a validated holder-scoped [`OsEntropySettings`] instance defaulting to `32..=64` inside `1..=4096`.
#[must_use]
pub fn build_os_entropy_settings(
    overrides: OsEntropySettingsConstructorParamsOverrides,
) -> OsEntropySettings {
    OsEntropySettings::try_new(build_os_entropy_settings_constructor_params(overrides))
        .expect("built OsEntropySettingsConstructorParams satisfy OS entropy draw bounds")
}

/// Optional field overrides for [`build_admit_os_entropy_settings_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsSuccessReturnOverrides {
    /// Optional replacement validated [`OsEntropySettings`].
    pub settings: Option<OsEntropySettings>,
}

/// Builds a valid [`AdmitOsEntropySettingsSuccessReturn`] instance.
#[must_use]
pub fn build_admit_os_entropy_settings_success_return(
    overrides: AdmitOsEntropySettingsSuccessReturnOverrides,
) -> AdmitOsEntropySettingsSuccessReturn {
    AdmitOsEntropySettingsSuccessReturn {
        settings: overrides.settings.unwrap_or_else(|| {
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Builds the canonical zero-setting empty JSON configuration object (`{}`).
#[must_use]
pub fn build_valid_os_entropy_settings_json() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Targeted corruptions for [`invalidate_os_entropy_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsEntropySettingsDocumentCorruptions {
    /// Optional replacement root JSON document (for example `null`, booleans, numbers, strings, or arrays).
    pub replacement_document: Option<serde_json::Value>,
    /// Optional unrecognized object key-value pairs inserted into `{}` when `replacement_document` is `None`.
    pub unexpected_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupt [`serde_json::Value`] settings document from [`build_valid_os_entropy_settings_json`], defaulting to a single unrecognized key when no corruption is specified.
#[must_use]
pub fn invalidate_os_entropy_settings_document(
    corruptions: OsEntropySettingsDocumentCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }
    let mut document = build_valid_os_entropy_settings_json();
    let fields = document
        .as_object_mut()
        .expect("build_valid_os_entropy_settings_json returns a JSON object");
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
    document
}

/// Production-typed function mock implementing [`super::AdmitOsEntropySettingsFn`] and returning built `32..=64` defaults.
pub fn mock_admit_os_entropy_settings(
    _deps: &AdmitOsEntropySettingsDeps,
    _params: AdmitOsEntropySettingsParams,
    _payload: serde_json::Value,
) -> AdmitOsEntropySettingsReturn {
    Ok(build_admit_os_entropy_settings_success_return(
        AdmitOsEntropySettingsSuccessReturnOverrides::default(),
    ))
}
