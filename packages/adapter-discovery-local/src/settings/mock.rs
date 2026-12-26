//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, valid JSON builder, production-typed function mock, and re-exported `proptest` generators and persisted regression fixtures for [`super`].

use discovery_port::declaration::DiscoveryPerSourceCandidateLimit;
use serde_json::{Map, Value};

use super::interface::{
    AdmitLocalDiscoverySettingsDeps, AdmitLocalDiscoverySettingsParams,
    AdmitLocalDiscoverySettingsReturn, LocalDiscoverySettingField, LocalDiscoverySettings,
    LocalDiscoverySettingsRegressionCase, LocalDiscoverySettingsSchemaVersion, LocalInterfaceScope,
};
pub use super::mock_proptest::{
    arb_malformed_local_discovery_settings_json, arb_valid_local_discovery_settings_json,
    local_discovery_settings_regression_cases,
};

const DEFAULT_REGRESSION_CASE_NAME: &str = "inverted_backoff_window_refused";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"retry_initial_backoff_millis":500,"retry_backoff_ceiling_millis":499}"#;

/// Optional overrides for [`build_admit_local_discovery_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLocalDiscoverySettingsDepsOverrides {}

/// Builds [`AdmitLocalDiscoverySettingsDeps`].
#[must_use]
pub const fn build_admit_local_discovery_settings_deps(
    overrides: AdmitLocalDiscoverySettingsDepsOverrides,
) -> AdmitLocalDiscoverySettingsDeps {
    let AdmitLocalDiscoverySettingsDepsOverrides {} = overrides;
    AdmitLocalDiscoverySettingsDeps {}
}

/// Optional overrides for [`build_admit_local_discovery_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLocalDiscoverySettingsParamsOverrides {}

/// Builds [`AdmitLocalDiscoverySettingsParams`].
#[must_use]
pub const fn build_admit_local_discovery_settings_params(
    overrides: AdmitLocalDiscoverySettingsParamsOverrides,
) -> AdmitLocalDiscoverySettingsParams {
    let AdmitLocalDiscoverySettingsParamsOverrides {} = overrides;
    AdmitLocalDiscoverySettingsParams {}
}

/// Optional field overrides for [`build_local_discovery_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoverySettingsOverrides {
    /// Optional replacement schema version (defaults to `V1`).
    pub schema_version: Option<LocalDiscoverySettingsSchemaVersion>,
    /// Optional replacement LAN interface scope (defaults to `PrivateLanInterfaces`).
    pub interface_scope: Option<LocalInterfaceScope>,
    /// Optional replacement per-query candidate limit (defaults to `64`).
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    /// Optional replacement call deadline in milliseconds (defaults to `2_000`).
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement initial retry backoff in milliseconds (defaults to `250`).
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement retry backoff ceiling in milliseconds (defaults to `5_000`).
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement max retry attempts (defaults to `3`).
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid [`LocalDiscoverySettings`] starting from [`LocalDiscoverySettings::defaults`].
#[must_use]
pub const fn build_local_discovery_settings(
    overrides: LocalDiscoverySettingsOverrides,
) -> LocalDiscoverySettings {
    let base = LocalDiscoverySettings::defaults();
    LocalDiscoverySettings {
        schema_version: match overrides.schema_version {
            Some(value) => value,
            None => base.schema_version,
        },
        interface_scope: match overrides.interface_scope {
            Some(value) => value,
            None => base.interface_scope,
        },
        max_candidates_per_query: match overrides.max_candidates_per_query {
            Some(value) => value,
            None => base.max_candidates_per_query,
        },
        call_deadline_millis: match overrides.call_deadline_millis {
            Some(value) => value,
            None => base.call_deadline_millis,
        },
        retry_initial_backoff_millis: match overrides.retry_initial_backoff_millis {
            Some(value) => value,
            None => base.retry_initial_backoff_millis,
        },
        retry_backoff_ceiling_millis: match overrides.retry_backoff_ceiling_millis {
            Some(value) => value,
            None => base.retry_backoff_ceiling_millis,
        },
        max_retry_attempts: match overrides.max_retry_attempts {
            Some(value) => value,
            None => base.max_retry_attempts,
        },
    }
}

/// Optional field overrides for [`build_valid_local_discovery_settings_json`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoverySettingsJsonOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<LocalDiscoverySettingsSchemaVersion>,
    /// Optional replacement LAN interface scope.
    pub interface_scope: Option<LocalInterfaceScope>,
    /// Optional replacement per-query candidate limit.
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    /// Optional replacement call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement initial retry backoff in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement max retry attempts.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid untrusted JSON document representing [`LocalDiscoverySettings`].
#[must_use]
pub fn build_valid_local_discovery_settings_json(
    overrides: LocalDiscoverySettingsJsonOverrides,
) -> Value {
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: overrides.schema_version,
        interface_scope: overrides.interface_scope,
        max_candidates_per_query: overrides.max_candidates_per_query,
        call_deadline_millis: overrides.call_deadline_millis,
        retry_initial_backoff_millis: overrides.retry_initial_backoff_millis,
        retry_backoff_ceiling_millis: overrides.retry_backoff_ceiling_millis,
        max_retry_attempts: overrides.max_retry_attempts,
    });
    let mut map = Map::new();
    map.insert(
        LocalDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String(settings.schema_version().name().to_owned()),
    );
    map.insert(
        LocalDiscoverySettingField::InterfaceScope.name().to_owned(),
        Value::String(settings.interface_scope().name().to_owned()),
    );
    map.insert(
        LocalDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(settings.max_candidates_per_query().get()),
    );
    map.insert(
        LocalDiscoverySettingField::CallDeadlineMillis
            .name()
            .to_owned(),
        Value::from(settings.call_deadline_millis()),
    );
    map.insert(
        LocalDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_initial_backoff_millis()),
    );
    map.insert(
        LocalDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_backoff_ceiling_millis()),
    );
    map.insert(
        LocalDiscoverySettingField::MaxRetryAttempts
            .name()
            .to_owned(),
        Value::from(settings.max_retry_attempts()),
    );
    Value::Object(map)
}

/// Optional field overrides for [`build_local_discovery_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoverySettingsRegressionCaseOverrides {
    /// Optional replacement descriptive name.
    pub name: Option<&'static str>,
    /// Optional replacement raw untrusted JSON byte payload.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a [`LocalDiscoverySettingsRegressionCase`] fixture.
#[must_use]
pub fn build_local_discovery_settings_regression_case(
    overrides: LocalDiscoverySettingsRegressionCaseOverrides,
) -> LocalDiscoverySettingsRegressionCase {
    LocalDiscoverySettingsRegressionCase {
        name: overrides.name.unwrap_or(DEFAULT_REGRESSION_CASE_NAME),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Production-typed function mock matching [`super::AdmitLocalDiscoverySettingsFn`].
pub fn mock_admit_local_discovery_settings(
    _deps: &AdmitLocalDiscoverySettingsDeps,
    _params: AdmitLocalDiscoverySettingsParams,
    _payload: Value,
) -> AdmitLocalDiscoverySettingsReturn {
    Ok(build_local_discovery_settings(
        LocalDiscoverySettingsOverrides {
            schema_version: None,
            interface_scope: None,
            max_candidates_per_query: None,
            call_deadline_millis: None,
            retry_initial_backoff_millis: None,
            retry_backoff_ceiling_millis: None,
            max_retry_attempts: None,
        },
    ))
}
