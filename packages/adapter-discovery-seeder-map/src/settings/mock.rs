//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, valid JSON builder, production-typed function mock, and re-exported `proptest` generators and persisted regression fixtures for [`super`].

use discovery_port::declaration::DiscoveryPerSourceCandidateLimit;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use serde_json::{Map, Value};

use super::interface::{
    AdmitSeederMapDiscoverySettingsDeps, AdmitSeederMapDiscoverySettingsParams,
    AdmitSeederMapDiscoverySettingsReturn, SeederMapDiscoverySettingField,
    SeederMapDiscoverySettings, SeederMapDiscoverySettingsRegressionCase,
    SeederMapDiscoverySettingsSchemaVersion,
};
pub use super::mock_proptest::{
    arb_malformed_seeder_map_discovery_settings_json, arb_valid_seeder_map_discovery_settings_json,
    seeder_map_discovery_settings_regression_cases,
};

const DEFAULT_REGRESSION_CASE_NAME: &str = "inverted_backoff_window_refused";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"retry_initial_backoff_millis":500,"retry_backoff_ceiling_millis":499}"#;

/// Optional overrides for [`build_admit_seeder_map_discovery_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSeederMapDiscoverySettingsDepsOverrides {}

/// Builds [`AdmitSeederMapDiscoverySettingsDeps`].
#[must_use]
pub const fn build_admit_seeder_map_discovery_settings_deps(
    overrides: AdmitSeederMapDiscoverySettingsDepsOverrides,
) -> AdmitSeederMapDiscoverySettingsDeps {
    let AdmitSeederMapDiscoverySettingsDepsOverrides {} = overrides;
    AdmitSeederMapDiscoverySettingsDeps {}
}

/// Optional overrides for [`build_admit_seeder_map_discovery_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSeederMapDiscoverySettingsParamsOverrides {}

/// Builds [`AdmitSeederMapDiscoverySettingsParams`].
#[must_use]
pub const fn build_admit_seeder_map_discovery_settings_params(
    overrides: AdmitSeederMapDiscoverySettingsParamsOverrides,
) -> AdmitSeederMapDiscoverySettingsParams {
    let AdmitSeederMapDiscoverySettingsParamsOverrides {} = overrides;
    AdmitSeederMapDiscoverySettingsParams {}
}

/// Optional field overrides for [`build_seeder_map_discovery_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoverySettingsOverrides {
    /// Optional replacement schema version (defaults to `V1`).
    pub schema_version: Option<SeederMapDiscoverySettingsSchemaVersion>,
    /// Optional replacement per-query deployment-locator limit (defaults to `8`).
    pub max_deployment_locators_per_query: Option<u8>,
    /// Optional replacement minimum settlement finality tier (defaults to `Soft`).
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement per-query candidate limit (defaults to `64`).
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    /// Optional replacement call deadline in milliseconds (defaults to `5_000`).
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement initial retry backoff in milliseconds (defaults to `250`).
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement retry backoff ceiling in milliseconds (defaults to `5_000`).
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement max retry attempts (defaults to `3`).
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid [`SeederMapDiscoverySettings`] starting from [`SeederMapDiscoverySettings::defaults`].
#[must_use]
pub const fn build_seeder_map_discovery_settings(
    overrides: SeederMapDiscoverySettingsOverrides,
) -> SeederMapDiscoverySettings {
    let base = SeederMapDiscoverySettings::defaults();
    SeederMapDiscoverySettings {
        schema_version: match overrides.schema_version {
            Some(value) => value,
            None => base.schema_version,
        },
        max_deployment_locators_per_query: match overrides.max_deployment_locators_per_query {
            Some(value) => value,
            None => base.max_deployment_locators_per_query,
        },
        minimum_settlement_tier: match overrides.minimum_settlement_tier {
            Some(value) => value,
            None => base.minimum_settlement_tier,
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

/// Optional field overrides for [`build_valid_seeder_map_discovery_settings_json`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoverySettingsJsonOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<SeederMapDiscoverySettingsSchemaVersion>,
    /// Optional replacement per-query deployment-locator limit.
    pub max_deployment_locators_per_query: Option<u8>,
    /// Optional replacement minimum settlement finality tier.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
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

/// Builds a valid untrusted JSON document representing [`SeederMapDiscoverySettings`].
#[must_use]
pub fn build_valid_seeder_map_discovery_settings_json(
    overrides: SeederMapDiscoverySettingsJsonOverrides,
) -> Value {
    let settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        schema_version: overrides.schema_version,
        max_deployment_locators_per_query: overrides.max_deployment_locators_per_query,
        minimum_settlement_tier: overrides.minimum_settlement_tier,
        max_candidates_per_query: overrides.max_candidates_per_query,
        call_deadline_millis: overrides.call_deadline_millis,
        retry_initial_backoff_millis: overrides.retry_initial_backoff_millis,
        retry_backoff_ceiling_millis: overrides.retry_backoff_ceiling_millis,
        max_retry_attempts: overrides.max_retry_attempts,
    });
    let mut map = Map::new();
    map.insert(
        SeederMapDiscoverySettingField::SchemaVersion
            .name()
            .to_owned(),
        Value::String(settings.schema_version().name().to_owned()),
    );
    map.insert(
        SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery
            .name()
            .to_owned(),
        Value::from(settings.max_deployment_locators_per_query()),
    );
    map.insert(
        SeederMapDiscoverySettingField::MinimumSettlementTier
            .name()
            .to_owned(),
        Value::String(settings.minimum_settlement_tier().name().to_owned()),
    );
    map.insert(
        SeederMapDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(settings.max_candidates_per_query().get()),
    );
    map.insert(
        SeederMapDiscoverySettingField::CallDeadlineMillis
            .name()
            .to_owned(),
        Value::from(settings.call_deadline_millis()),
    );
    map.insert(
        SeederMapDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_initial_backoff_millis()),
    );
    map.insert(
        SeederMapDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_backoff_ceiling_millis()),
    );
    map.insert(
        SeederMapDiscoverySettingField::MaxRetryAttempts
            .name()
            .to_owned(),
        Value::from(settings.max_retry_attempts()),
    );
    Value::Object(map)
}

/// Optional field overrides for [`build_seeder_map_discovery_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoverySettingsRegressionCaseOverrides {
    /// Optional replacement descriptive name.
    pub name: Option<&'static str>,
    /// Optional replacement raw untrusted JSON byte payload.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a [`SeederMapDiscoverySettingsRegressionCase`] fixture.
#[must_use]
pub fn build_seeder_map_discovery_settings_regression_case(
    overrides: SeederMapDiscoverySettingsRegressionCaseOverrides,
) -> SeederMapDiscoverySettingsRegressionCase {
    SeederMapDiscoverySettingsRegressionCase {
        name: overrides.name.unwrap_or(DEFAULT_REGRESSION_CASE_NAME),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Production-typed function mock matching [`super::AdmitSeederMapDiscoverySettingsFn`].
pub fn mock_admit_seeder_map_discovery_settings(
    _deps: &AdmitSeederMapDiscoverySettingsDeps,
    _params: AdmitSeederMapDiscoverySettingsParams,
    _payload: Value,
) -> AdmitSeederMapDiscoverySettingsReturn {
    Ok(build_seeder_map_discovery_settings(
        SeederMapDiscoverySettingsOverrides {
            schema_version: None,
            max_deployment_locators_per_query: None,
            minimum_settlement_tier: None,
            max_candidates_per_query: None,
            call_deadline_millis: None,
            retry_initial_backoff_millis: None,
            retry_backoff_ceiling_millis: None,
            max_retry_attempts: None,
        },
    ))
}
