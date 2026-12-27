//! Reusable `test-support` builders, valid JSON document helper, and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::interface::{
    AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsParams,
    DEFAULT_ANNOUNCE_FAN_OUT, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
    DEFAULT_MAX_HTTP_RESPONSE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_TRACKER_URLS, MAX_ANNOUNCE_FAN_OUT, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_HTTP_RESPONSE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_MAX_UDP_DATAGRAM_BYTES,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MAX_TRACKER_ENDPOINTS, MIN_ANNOUNCE_FAN_OUT, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_HTTP_RESPONSE_BYTES, MIN_MAX_RETRY_ATTEMPTS, MIN_MAX_UDP_DATAGRAM_BYTES,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    TrackerDiscoverySettingField, TrackerDiscoverySettings, TrackerDiscoverySettingsSchemaVersion,
    TrackerEndpointUrl,
};

/// Optional field overrides for [`build_tracker_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerEndpointUrlOverrides {
    /// Optional replacement `http://` or `udp://` tracker endpoint URL string.
    pub url: Option<String>,
}

/// Builds a validated [`TrackerEndpointUrl`] instance through [`TrackerEndpointUrl::try_from_url`].
#[must_use]
pub fn build_tracker_endpoint_url(overrides: TrackerEndpointUrlOverrides) -> TrackerEndpointUrl {
    let url = overrides
        .url
        .unwrap_or_else(|| DEFAULT_TRACKER_URLS[0].to_owned());
    TrackerEndpointUrl::try_from_url(&url, 0)
        .expect("built TrackerEndpointUrlOverrides satisfy tracker URL invariants")
}

/// Optional field overrides for [`build_admit_tracker_discovery_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitTrackerDiscoverySettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitTrackerDiscoverySettingsDeps`] instance.
#[must_use]
pub const fn build_admit_tracker_discovery_settings_deps(
    overrides: AdmitTrackerDiscoverySettingsDepsOverrides,
) -> AdmitTrackerDiscoverySettingsDeps {
    let AdmitTrackerDiscoverySettingsDepsOverrides {} = overrides;
    AdmitTrackerDiscoverySettingsDeps {}
}

/// Optional field overrides for [`build_admit_tracker_discovery_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitTrackerDiscoverySettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitTrackerDiscoverySettingsParams`] instance.
#[must_use]
pub const fn build_admit_tracker_discovery_settings_params(
    overrides: AdmitTrackerDiscoverySettingsParamsOverrides,
) -> AdmitTrackerDiscoverySettingsParams {
    let AdmitTrackerDiscoverySettingsParamsOverrides {} = overrides;
    AdmitTrackerDiscoverySettingsParams {}
}

/// Optional field overrides for [`build_tracker_discovery_settings`] and [`build_valid_tracker_discovery_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoverySettingsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<TrackerDiscoverySettingsSchemaVersion>,
    /// Optional replacement tracker endpoint URL list.
    pub tracker_urls: Option<Vec<TrackerEndpointUrl>>,
    /// Optional replacement simultaneous outbound tracker announce fan-out.
    pub announce_fan_out: Option<u8>,
    /// Optional replacement HTTP tracker response body ceiling in bytes.
    pub max_http_response_bytes: Option<u32>,
    /// Optional replacement BEP-15 UDP tracker datagram receive buffer ceiling in bytes.
    pub max_udp_datagram_bytes: Option<u16>,
    /// Optional replacement per-query candidate peer limit.
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement exponential retry initial backoff in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempt count.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid untrusted [`serde_json::Value`] configuration document from [`TrackerDiscoverySettingsOverrides`].
#[must_use]
pub fn build_valid_tracker_discovery_settings_json(
    overrides: TrackerDiscoverySettingsOverrides,
) -> serde_json::Value {
    let schema_version = overrides
        .schema_version
        .unwrap_or(TrackerDiscoverySettingsSchemaVersion::V1);
    let tracker_urls: Vec<String> = match overrides.tracker_urls {
        Some(urls) => urls.iter().map(TrackerEndpointUrl::canonical_url).collect(),
        None => DEFAULT_TRACKER_URLS
            .iter()
            .map(|url| (*url).to_owned())
            .collect(),
    };
    let announce_fan_out = overrides
        .announce_fan_out
        .unwrap_or(DEFAULT_ANNOUNCE_FAN_OUT);
    let max_http_response_bytes = overrides
        .max_http_response_bytes
        .unwrap_or(DEFAULT_MAX_HTTP_RESPONSE_BYTES);
    let max_udp_datagram_bytes = overrides
        .max_udp_datagram_bytes
        .unwrap_or(DEFAULT_MAX_UDP_DATAGRAM_BYTES);
    let max_candidates_per_query = overrides
        .max_candidates_per_query
        .map_or(DEFAULT_MAX_CANDIDATES_PER_QUERY, |limit| limit.get());
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS);
    let retry_initial_backoff_millis = overrides
        .retry_initial_backoff_millis
        .unwrap_or(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS);
    let retry_backoff_ceiling_millis = overrides
        .retry_backoff_ceiling_millis
        .unwrap_or(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS);
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS);

    let mut map = serde_json::Map::new();
    map.insert(
        TrackerDiscoverySettingField::SchemaVersion
            .name()
            .to_owned(),
        serde_json::Value::String(schema_version.name().to_owned()),
    );
    map.insert(
        TrackerDiscoverySettingField::TrackerUrls.name().to_owned(),
        serde_json::Value::Array(
            tracker_urls
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    map.insert(
        TrackerDiscoverySettingField::AnnounceFanOut
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(announce_fan_out).into()),
    );
    map.insert(
        TrackerDiscoverySettingField::MaxHttpResponseBytes
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(max_http_response_bytes).into()),
    );
    map.insert(
        TrackerDiscoverySettingField::MaxUdpDatagramBytes
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(max_udp_datagram_bytes).into()),
    );
    map.insert(
        TrackerDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        serde_json::Value::Number(max_candidates_per_query.into()),
    );
    map.insert(
        TrackerDiscoverySettingField::CallDeadlineMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(call_deadline_millis.into()),
    );
    map.insert(
        TrackerDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(retry_initial_backoff_millis.into()),
    );
    map.insert(
        TrackerDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(retry_backoff_ceiling_millis.into()),
    );
    map.insert(
        TrackerDiscoverySettingField::MaxRetryAttempts
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(max_retry_attempts).into()),
    );
    serde_json::Value::Object(map)
}

/// Builds a validated [`TrackerDiscoverySettings`] instance through [`super::admit_tracker_discovery_settings`].
#[must_use]
pub fn build_tracker_discovery_settings(
    overrides: TrackerDiscoverySettingsOverrides,
) -> TrackerDiscoverySettings {
    let payload = build_valid_tracker_discovery_settings_json(overrides);
    let deps = build_admit_tracker_discovery_settings_deps(
        AdmitTrackerDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_tracker_discovery_settings_params(
        AdmitTrackerDiscoverySettingsParamsOverrides::default(),
    );
    super::admit_tracker_discovery_settings(&deps, params, payload)
        .expect("built TrackerDiscoverySettingsOverrides satisfy all tracker settings invariants")
}

/// Persisted valid or malformed settings regression fixture replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerDiscoverySettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub label: &'static str,
    /// `true` when `payload` must be admitted; `false` when `payload` must be refused.
    pub expected_valid: bool,
    /// Untrusted JSON document replayed through [`super::admit_tracker_discovery_settings`].
    pub payload: serde_json::Value,
}

/// Returns persisted valid and malformed [`TrackerDiscoverySettingsRegressionCase`] fixtures replayed ahead of seeded generator runs.
#[must_use]
pub fn persisted_tracker_discovery_settings_regression_cases()
-> Vec<TrackerDiscoverySettingsRegressionCase> {
    let oversized_doc = "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES);
    let oversized_string = "s".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1));

    let mut too_many_keys_map = serde_json::Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        too_many_keys_map.insert(format!("key_{idx:02}"), serde_json::json!(1));
    }

    let too_many_trackers: Vec<String> = (0..=MAX_TRACKER_ENDPOINTS)
        .map(|idx| format!("udp://tracker-{idx}.example:6969/announce"))
        .collect();

    vec![
        TrackerDiscoverySettingsRegressionCase {
            label: "valid-empty-object-defaults",
            expected_valid: true,
            payload: serde_json::json!({}),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "valid-explicit-min-extrema",
            expected_valid: true,
            payload: serde_json::json!({
                "schema_version": "v1",
                "tracker_urls": ["http://127.0.0.1"],
                "announce_fan_out": MIN_ANNOUNCE_FAN_OUT,
                "max_http_response_bytes": MIN_MAX_HTTP_RESPONSE_BYTES,
                "max_udp_datagram_bytes": MIN_MAX_UDP_DATAGRAM_BYTES,
                "max_candidates_per_query": MIN_CANDIDATES_PER_SOURCE_LIMIT,
                "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS,
                "retry_initial_backoff_millis": MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                "retry_backoff_ceiling_millis": MIN_RETRY_BACKOFF_CEILING_MILLIS,
                "max_retry_attempts": MIN_MAX_RETRY_ATTEMPTS,
            }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "valid-explicit-max-extrema-ipv6",
            expected_valid: true,
            payload: serde_json::json!({
                "schema_version": "v1",
                "tracker_urls": [
                    "udp://[2001:db8::1]:65535/announce",
                    "http://[2001:db8::2]:8080/v1/announce"
                ],
                "announce_fan_out": MAX_ANNOUNCE_FAN_OUT,
                "max_http_response_bytes": MAX_MAX_HTTP_RESPONSE_BYTES,
                "max_udp_datagram_bytes": MAX_MAX_UDP_DATAGRAM_BYTES,
                "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT,
                "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS,
                "retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                "retry_backoff_ceiling_millis": MAX_RETRY_BACKOFF_CEILING_MILLIS,
                "max_retry_attempts": MAX_MAX_RETRY_ATTEMPTS,
            }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-document-exceeds-size-limit",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": oversized_doc }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-document-not-object",
            expected_valid: false,
            payload: serde_json::json!(["udp://tracker.chaintorrent.org:6969/announce"]),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-too-many-document-keys",
            expected_valid: false,
            payload: serde_json::Value::Object(too_many_keys_map),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-unknown-setting-key",
            expected_valid: false,
            payload: serde_json::json!({ "unexpected_option": true }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-oversized-schema-version-string",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": oversized_string }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-unsupported-schema-version",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": "v99" }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-empty-tracker-urls",
            expected_valid: false,
            payload: serde_json::json!({ "tracker_urls": [] }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-too-many-tracker-urls",
            expected_valid: false,
            payload: serde_json::json!({ "tracker_urls": too_many_trackers }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-unsupported-https-tracker-scheme",
            expected_valid: false,
            payload: serde_json::json!({
                "tracker_urls": ["https://tracker.chaintorrent.org/announce"]
            }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-portless-udp-tracker-url",
            expected_valid: false,
            payload: serde_json::json!({
                "tracker_urls": ["udp://tracker.chaintorrent.org/announce"]
            }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-tracker-url-with-userinfo-and-query",
            expected_valid: false,
            payload: serde_json::json!({
                "tracker_urls": ["http://user:pass@tracker.chaintorrent.org:6969/announce?key=1"]
            }),
        },
        TrackerDiscoverySettingsRegressionCase {
            label: "malformed-inverted-backoff-window",
            expected_valid: false,
            payload: serde_json::json!({
                "retry_initial_backoff_millis": 500,
                "retry_backoff_ceiling_millis": 250,
            }),
        },
    ]
}
