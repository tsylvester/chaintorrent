//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, valid JSON builder, production-typed function mock, and re-exported `proptest` generators and persisted regression fixtures for [`super`].

use discovery_port::declaration::DiscoveryPerSourceCandidateLimit;
use serde_json::{Map, Value};

use super::interface::{
    AdmitPexDiscoverySettingsDeps, AdmitPexDiscoverySettingsParams,
    AdmitPexDiscoverySettingsReturn, PexDiscoverySettingField, PexDiscoverySettings,
    PexDiscoverySettingsRegressionCase, PexDiscoverySettingsSchemaVersion,
};
pub use super::mock_proptest::{
    arb_malformed_pex_discovery_settings_json, arb_valid_pex_discovery_settings_json,
    pex_discovery_settings_regression_cases,
};

const DEFAULT_REGRESSION_CASE_NAME: &str = "inverted_backoff_window_refused";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] =
    br#"{"retry_initial_backoff_millis":500,"retry_backoff_ceiling_millis":499}"#;

/// Optional overrides for [`build_admit_pex_discovery_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitPexDiscoverySettingsDepsOverrides {}

/// Builds [`AdmitPexDiscoverySettingsDeps`].
#[must_use]
pub const fn build_admit_pex_discovery_settings_deps(
    overrides: AdmitPexDiscoverySettingsDepsOverrides,
) -> AdmitPexDiscoverySettingsDeps {
    let AdmitPexDiscoverySettingsDepsOverrides {} = overrides;
    AdmitPexDiscoverySettingsDeps {}
}

/// Optional overrides for [`build_admit_pex_discovery_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitPexDiscoverySettingsParamsOverrides {}

/// Builds [`AdmitPexDiscoverySettingsParams`].
#[must_use]
pub const fn build_admit_pex_discovery_settings_params(
    overrides: AdmitPexDiscoverySettingsParamsOverrides,
) -> AdmitPexDiscoverySettingsParams {
    let AdmitPexDiscoverySettingsParamsOverrides {} = overrides;
    AdmitPexDiscoverySettingsParams {}
}

/// Optional field overrides for [`build_pex_discovery_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoverySettingsOverrides {
    /// Optional replacement schema version (defaults to `V1`).
    pub schema_version: Option<PexDiscoverySettingsSchemaVersion>,
    /// Optional replacement peer-exchange partner fan-out (defaults to `8`).
    pub max_peer_fan_out: Option<u8>,
    /// Optional replacement observation rounds per query (defaults to `3`).
    pub max_observation_rounds: Option<u8>,
    /// Optional replacement per-message BEP-11 `ut_pex` payload byte ceiling (defaults to `4_096`).
    pub max_pex_message_bytes: Option<u16>,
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

/// Builds a valid [`PexDiscoverySettings`] starting from [`PexDiscoverySettings::defaults`].
#[must_use]
pub const fn build_pex_discovery_settings(
    overrides: PexDiscoverySettingsOverrides,
) -> PexDiscoverySettings {
    let base = PexDiscoverySettings::defaults();
    PexDiscoverySettings {
        schema_version: match overrides.schema_version {
            Some(value) => value,
            None => base.schema_version,
        },
        max_peer_fan_out: match overrides.max_peer_fan_out {
            Some(value) => value,
            None => base.max_peer_fan_out,
        },
        max_observation_rounds: match overrides.max_observation_rounds {
            Some(value) => value,
            None => base.max_observation_rounds,
        },
        max_pex_message_bytes: match overrides.max_pex_message_bytes {
            Some(value) => value,
            None => base.max_pex_message_bytes,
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

/// Optional field overrides for [`build_valid_pex_discovery_settings_json`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoverySettingsJsonOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<PexDiscoverySettingsSchemaVersion>,
    /// Optional replacement peer-exchange partner fan-out.
    pub max_peer_fan_out: Option<u8>,
    /// Optional replacement observation rounds per query.
    pub max_observation_rounds: Option<u8>,
    /// Optional replacement per-message BEP-11 `ut_pex` payload byte ceiling.
    pub max_pex_message_bytes: Option<u16>,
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

/// Builds a valid untrusted JSON document representing [`PexDiscoverySettings`].
#[must_use]
pub fn build_valid_pex_discovery_settings_json(
    overrides: PexDiscoverySettingsJsonOverrides,
) -> Value {
    let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        schema_version: overrides.schema_version,
        max_peer_fan_out: overrides.max_peer_fan_out,
        max_observation_rounds: overrides.max_observation_rounds,
        max_pex_message_bytes: overrides.max_pex_message_bytes,
        max_candidates_per_query: overrides.max_candidates_per_query,
        call_deadline_millis: overrides.call_deadline_millis,
        retry_initial_backoff_millis: overrides.retry_initial_backoff_millis,
        retry_backoff_ceiling_millis: overrides.retry_backoff_ceiling_millis,
        max_retry_attempts: overrides.max_retry_attempts,
    });
    let mut map = Map::new();
    map.insert(
        PexDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String(settings.schema_version().name().to_owned()),
    );
    map.insert(
        PexDiscoverySettingField::MaxPeerFanOut.name().to_owned(),
        Value::from(settings.max_peer_fan_out()),
    );
    map.insert(
        PexDiscoverySettingField::MaxObservationRounds
            .name()
            .to_owned(),
        Value::from(settings.max_observation_rounds()),
    );
    map.insert(
        PexDiscoverySettingField::MaxPexMessageBytes
            .name()
            .to_owned(),
        Value::from(settings.max_pex_message_bytes()),
    );
    map.insert(
        PexDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(settings.max_candidates_per_query().get()),
    );
    map.insert(
        PexDiscoverySettingField::CallDeadlineMillis
            .name()
            .to_owned(),
        Value::from(settings.call_deadline_millis()),
    );
    map.insert(
        PexDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_initial_backoff_millis()),
    );
    map.insert(
        PexDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(settings.retry_backoff_ceiling_millis()),
    );
    map.insert(
        PexDiscoverySettingField::MaxRetryAttempts.name().to_owned(),
        Value::from(settings.max_retry_attempts()),
    );
    Value::Object(map)
}

/// Optional field overrides for [`build_pex_discovery_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoverySettingsRegressionCaseOverrides {
    /// Optional replacement descriptive name.
    pub name: Option<&'static str>,
    /// Optional replacement raw untrusted JSON byte payload.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a [`PexDiscoverySettingsRegressionCase`] fixture.
#[must_use]
pub fn build_pex_discovery_settings_regression_case(
    overrides: PexDiscoverySettingsRegressionCaseOverrides,
) -> PexDiscoverySettingsRegressionCase {
    PexDiscoverySettingsRegressionCase {
        name: overrides.name.unwrap_or(DEFAULT_REGRESSION_CASE_NAME),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Production-typed function mock matching [`super::AdmitPexDiscoverySettingsFn`].
pub fn mock_admit_pex_discovery_settings(
    _deps: &AdmitPexDiscoverySettingsDeps,
    _params: AdmitPexDiscoverySettingsParams,
    _payload: Value,
) -> AdmitPexDiscoverySettingsReturn {
    Ok(build_pex_discovery_settings(
        PexDiscoverySettingsOverrides {
            schema_version: None,
            max_peer_fan_out: None,
            max_observation_rounds: None,
            max_pex_message_bytes: None,
            max_candidates_per_query: None,
            call_deadline_millis: None,
            retry_initial_backoff_millis: None,
            retry_backoff_ceiling_millis: None,
            max_retry_attempts: None,
        },
    ))
}
