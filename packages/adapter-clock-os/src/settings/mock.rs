//! Reusable `test-support` builders, untrusted JSON invalidators, standalone function mock, and deterministic `proptest`-seeded valid/malformed settings document generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use clock_port::declaration::ClockAuthorityScope;

use super::interface::{
    AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, AdmitOsClockSettingsReturn,
    DEFAULT_CALL_DEADLINE_MILLIS, OsClockSettingKey, OsClockSettings, OsClockSettingsPayload,
};
pub use super::mock_generators::{
    OsClockSettingsDocumentSample, generate_malformed_os_clock_settings_documents,
    generate_valid_os_clock_settings_documents,
};

/// Interior default [`ClockAuthorityScope`] used by [`build_os_clock_settings_payload`], [`build_os_clock_settings_json`], and [`build_os_clock_settings`].
pub const DEFAULT_MOCK_AUTHORITY_SCOPE: ClockAuthorityScope =
    ClockAuthorityScope::WallAndMonotonicReadOnly;

/// Optional field overrides for [`build_admit_os_clock_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitOsClockSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitOsClockSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_os_clock_settings_deps(
    overrides: AdmitOsClockSettingsDepsOverrides,
) -> AdmitOsClockSettingsDeps {
    let AdmitOsClockSettingsDepsOverrides {} = overrides;
    AdmitOsClockSettingsDeps {}
}

/// Optional field overrides for [`build_admit_os_clock_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitOsClockSettingsParamsOverrides {
    /// Optional replacement holder-scoped authority ceiling (defaults to [`ClockAuthorityScope::WallAndMonotonicReadAndWait`]).
    pub holder_scope_ceiling: Option<ClockAuthorityScope>,
}

/// Builds valid [`AdmitOsClockSettingsParams`] defaulting to [`ClockAuthorityScope::WallAndMonotonicReadAndWait`].
#[must_use]
pub fn build_admit_os_clock_settings_params(
    overrides: AdmitOsClockSettingsParamsOverrides,
) -> AdmitOsClockSettingsParams {
    AdmitOsClockSettingsParams {
        holder_scope_ceiling: overrides
            .holder_scope_ceiling
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadAndWait),
    }
}

/// Optional field overrides for [`build_os_clock_settings_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsClockSettingsPayloadOverrides {
    /// Optional replacement admitted [`ClockAuthorityScope`] (defaults to [`DEFAULT_MOCK_AUTHORITY_SCOPE`]).
    pub authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `Option<u64>` operational call deadline (defaults to `Some(DEFAULT_CALL_DEADLINE_MILLIS)`).
    pub call_deadline_millis: Option<Option<u64>>,
}

/// Builds a valid [`OsClockSettingsPayload`] instance defaulting to [`DEFAULT_MOCK_AUTHORITY_SCOPE`] and `Some(DEFAULT_CALL_DEADLINE_MILLIS)`.
#[must_use]
pub fn build_os_clock_settings_payload(
    overrides: OsClockSettingsPayloadOverrides,
) -> OsClockSettingsPayload {
    OsClockSettingsPayload {
        authority_scope: overrides
            .authority_scope
            .unwrap_or(DEFAULT_MOCK_AUTHORITY_SCOPE),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(Some(DEFAULT_CALL_DEADLINE_MILLIS)),
    }
}

/// Optional field overrides for [`build_os_clock_settings_json`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsClockSettingsJsonOverrides {
    /// Optional replacement [`ClockAuthorityScope`] rendered via [`ClockAuthorityScope::name`] (defaults to [`DEFAULT_MOCK_AUTHORITY_SCOPE`]).
    pub authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `Option<u64>` call deadline (`None` omits `"call_deadline_millis"`; outer `None` defaults to `Some(DEFAULT_CALL_DEADLINE_MILLIS)`).
    pub call_deadline_millis: Option<Option<u64>>,
}

/// Builds a valid untrusted [`serde_json::Value`] settings document for `adapter-clock-os`.
#[must_use]
pub fn build_os_clock_settings_json(overrides: OsClockSettingsJsonOverrides) -> serde_json::Value {
    let authority_scope = overrides
        .authority_scope
        .unwrap_or(DEFAULT_MOCK_AUTHORITY_SCOPE);
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(Some(DEFAULT_CALL_DEADLINE_MILLIS));
    let mut map = serde_json::Map::new();
    map.insert(
        String::from(OsClockSettingKey::AuthorityScope.name()),
        serde_json::Value::String(String::from(authority_scope.name())),
    );
    if let Some(millis) = call_deadline_millis {
        map.insert(
            String::from(OsClockSettingKey::CallDeadlineMillis.name()),
            serde_json::Value::Number(millis.into()),
        );
    }
    serde_json::Value::Object(map)
}

/// Optional field overrides for [`build_os_clock_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsClockSettingsOverrides {
    /// Optional replacement holder-scoped [`ClockAuthorityScope`] (defaults to [`DEFAULT_MOCK_AUTHORITY_SCOPE`]).
    pub authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement operational call deadline in milliseconds (defaults to [`DEFAULT_CALL_DEADLINE_MILLIS`]).
    pub call_deadline_millis: Option<u64>,
}

/// Builds a validated [`OsClockSettings`] instance by routing through [`super::admit_os_clock_settings`].
#[must_use]
pub fn build_os_clock_settings(overrides: OsClockSettingsOverrides) -> OsClockSettings {
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
        holder_scope_ceiling: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
    });
    let payload = build_os_clock_settings_json(OsClockSettingsJsonOverrides {
        authority_scope: overrides.authority_scope,
        call_deadline_millis: Some(Some(
            overrides
                .call_deadline_millis
                .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        )),
    });
    super::admit_os_clock_settings(&deps, params, payload)
        .expect("built OsClockSettingsOverrides satisfy admit_os_clock_settings")
}

/// Targeted corruptions for [`invalidate_os_clock_settings_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsClockSettingsPayloadCorruptions {
    /// Optional replacement root JSON value (for non-object document corruption).
    pub replacement_document: Option<serde_json::Value>,
    /// When `true`, removes `"authority_scope"` from the built JSON object.
    pub remove_authority_scope: bool,
    /// When `true`, removes `"call_deadline_millis"` from the built JSON object.
    pub remove_call_deadline_millis: bool,
    /// Optional replacement raw JSON value for `"authority_scope"`.
    pub authority_scope: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"call_deadline_millis"`.
    pub call_deadline_millis: Option<serde_json::Value>,
    /// Optional additional raw key-value entries inserted into the JSON object.
    pub extra_entries: Option<BTreeMap<String, serde_json::Value>>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] settings document from [`build_os_clock_settings_json`], defaulting to inserting an unrecognized key when no corruption is specified.
#[must_use]
pub fn invalidate_os_clock_settings_payload(
    corruptions: OsClockSettingsPayloadCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }
    let mut document = build_os_clock_settings_json(OsClockSettingsJsonOverrides::default());
    let fields = document
        .as_object_mut()
        .expect("build_os_clock_settings_json returns a JSON object");

    let mut mutated = false;
    if corruptions.remove_authority_scope {
        fields.remove(OsClockSettingKey::AuthorityScope.name());
        mutated = true;
    }
    if corruptions.remove_call_deadline_millis {
        fields.remove(OsClockSettingKey::CallDeadlineMillis.name());
        mutated = true;
    }
    if let Some(authority_scope) = corruptions.authority_scope {
        fields.insert(
            String::from(OsClockSettingKey::AuthorityScope.name()),
            authority_scope,
        );
        mutated = true;
    }
    if let Some(call_deadline_millis) = corruptions.call_deadline_millis {
        fields.insert(
            String::from(OsClockSettingKey::CallDeadlineMillis.name()),
            call_deadline_millis,
        );
        mutated = true;
    }
    if let Some(extra_entries) = corruptions.extra_entries {
        for (key, value) in extra_entries {
            fields.insert(key, value);
            mutated = true;
        }
    }
    if !mutated {
        fields.insert(
            String::from("unexpected_setting"),
            serde_json::Value::Bool(true),
        );
    }
    document
}

/// Production-typed function mock implementing [`super::AdmitOsClockSettingsFn`] and returning built default [`OsClockSettings`].
pub fn mock_admit_os_clock_settings(
    _deps: &AdmitOsClockSettingsDeps,
    _params: AdmitOsClockSettingsParams,
    _payload: serde_json::Value,
) -> AdmitOsClockSettingsReturn {
    Ok(build_os_clock_settings(OsClockSettingsOverrides::default()))
}
