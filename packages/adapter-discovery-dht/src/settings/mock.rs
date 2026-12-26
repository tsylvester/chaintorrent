//! Reusable `test-support` builders, valid JSON document helper, and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::interface::{
    AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsParams, DEFAULT_BOOTSTRAP_ENDPOINTS,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_CONCURRENT_LOOKUPS,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_UDP_BIND_PORT, DhtBootstrapNode, DhtDiscoverySettingField, DhtDiscoverySettings,
    DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope, MAX_BOOTSTRAP_NODES,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_EXPLICIT_UDP_BIND_PORT, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES,
};

/// Optional field overrides for [`build_dht_bootstrap_node`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtBootstrapNodeOverrides {
    /// Optional replacement `host:port` or `[ipv6]:port` bootstrap endpoint string.
    pub endpoint: Option<String>,
}

/// Builds a validated [`DhtBootstrapNode`] instance through [`DhtBootstrapNode::try_from_endpoint`].
#[must_use]
pub fn build_dht_bootstrap_node(overrides: DhtBootstrapNodeOverrides) -> DhtBootstrapNode {
    let endpoint = overrides
        .endpoint
        .unwrap_or_else(|| DEFAULT_BOOTSTRAP_ENDPOINTS[0].to_owned());
    DhtBootstrapNode::try_from_endpoint(&endpoint, 0)
        .expect("built DhtBootstrapNodeOverrides satisfy bootstrap endpoint invariants")
}

/// Optional field overrides for [`build_admit_dht_discovery_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitDhtDiscoverySettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitDhtDiscoverySettingsDeps`] instance.
#[must_use]
pub const fn build_admit_dht_discovery_settings_deps(
    overrides: AdmitDhtDiscoverySettingsDepsOverrides,
) -> AdmitDhtDiscoverySettingsDeps {
    let AdmitDhtDiscoverySettingsDepsOverrides {} = overrides;
    AdmitDhtDiscoverySettingsDeps {}
}

/// Optional field overrides for [`build_admit_dht_discovery_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitDhtDiscoverySettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitDhtDiscoverySettingsParams`] instance.
#[must_use]
pub const fn build_admit_dht_discovery_settings_params(
    overrides: AdmitDhtDiscoverySettingsParamsOverrides,
) -> AdmitDhtDiscoverySettingsParams {
    let AdmitDhtDiscoverySettingsParamsOverrides {} = overrides;
    AdmitDhtDiscoverySettingsParams {}
}

/// Optional field overrides for [`build_dht_discovery_settings`] and [`build_valid_dht_discovery_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoverySettingsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<DhtDiscoverySettingsSchemaVersion>,
    /// Optional replacement bootstrap endpoint list.
    pub bootstrap_nodes: Option<Vec<DhtBootstrapNode>>,
    /// Optional replacement Kademlia query fan-out.
    pub query_fan_out: Option<u8>,
    /// Optional replacement concurrent active lookup ceiling.
    pub max_concurrent_lookups: Option<u8>,
    /// Optional replacement per-query candidate peer limit.
    pub max_candidates_per_query: Option<DiscoveryPerSourceCandidateLimit>,
    /// Optional replacement local UDP socket bind scope.
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement local UDP bind port (`0` or `1_024..=65_535`).
    pub udp_bind_port: Option<u16>,
    /// Optional replacement KRPC UDP datagram receive buffer ceiling in bytes.
    pub max_udp_datagram_bytes: Option<u16>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement exponential retry initial backoff in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempt count.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid untrusted [`serde_json::Value`] configuration document from [`DhtDiscoverySettingsOverrides`].
#[must_use]
pub fn build_valid_dht_discovery_settings_json(
    overrides: DhtDiscoverySettingsOverrides,
) -> serde_json::Value {
    let schema_version = overrides
        .schema_version
        .unwrap_or(DhtDiscoverySettingsSchemaVersion::V1);
    let bootstrap_endpoints: Vec<String> = match overrides.bootstrap_nodes {
        Some(nodes) => nodes.iter().map(DhtBootstrapNode::endpoint).collect(),
        None => DEFAULT_BOOTSTRAP_ENDPOINTS
            .iter()
            .map(|endpoint| (*endpoint).to_owned())
            .collect(),
    };
    let query_fan_out = overrides.query_fan_out.unwrap_or(DEFAULT_QUERY_FAN_OUT);
    let max_concurrent_lookups = overrides
        .max_concurrent_lookups
        .unwrap_or(DEFAULT_MAX_CONCURRENT_LOOKUPS);
    let max_candidates_per_query = overrides
        .max_candidates_per_query
        .map_or(DEFAULT_MAX_CANDIDATES_PER_QUERY, |limit| limit.get());
    let udp_bind_scope = overrides
        .udp_bind_scope
        .unwrap_or(DhtUdpBindScope::Ipv4Unspecified);
    let udp_bind_port = overrides.udp_bind_port.unwrap_or(DEFAULT_UDP_BIND_PORT);
    let max_udp_datagram_bytes = overrides
        .max_udp_datagram_bytes
        .unwrap_or(DEFAULT_MAX_UDP_DATAGRAM_BYTES);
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
        DhtDiscoverySettingField::SchemaVersion.name().to_owned(),
        serde_json::Value::String(schema_version.name().to_owned()),
    );
    map.insert(
        DhtDiscoverySettingField::BootstrapNodes.name().to_owned(),
        serde_json::Value::Array(
            bootstrap_endpoints
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    map.insert(
        DhtDiscoverySettingField::QueryFanOut.name().to_owned(),
        serde_json::Value::Number(u64::from(query_fan_out).into()),
    );
    map.insert(
        DhtDiscoverySettingField::MaxConcurrentLookups
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(max_concurrent_lookups).into()),
    );
    map.insert(
        DhtDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        serde_json::Value::Number(max_candidates_per_query.into()),
    );
    map.insert(
        DhtDiscoverySettingField::UdpBindScope.name().to_owned(),
        serde_json::Value::String(udp_bind_scope.name().to_owned()),
    );
    map.insert(
        DhtDiscoverySettingField::UdpBindPort.name().to_owned(),
        serde_json::Value::Number(u64::from(udp_bind_port).into()),
    );
    map.insert(
        DhtDiscoverySettingField::MaxUdpDatagramBytes
            .name()
            .to_owned(),
        serde_json::Value::Number(u64::from(max_udp_datagram_bytes).into()),
    );
    map.insert(
        DhtDiscoverySettingField::CallDeadlineMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(call_deadline_millis.into()),
    );
    map.insert(
        DhtDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(retry_initial_backoff_millis.into()),
    );
    map.insert(
        DhtDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        serde_json::Value::Number(retry_backoff_ceiling_millis.into()),
    );
    map.insert(
        DhtDiscoverySettingField::MaxRetryAttempts.name().to_owned(),
        serde_json::Value::Number(u64::from(max_retry_attempts).into()),
    );
    serde_json::Value::Object(map)
}

/// Builds a validated [`DhtDiscoverySettings`] instance through [`super::admit_dht_discovery_settings`].
#[must_use]
pub fn build_dht_discovery_settings(
    overrides: DhtDiscoverySettingsOverrides,
) -> DhtDiscoverySettings {
    let payload = build_valid_dht_discovery_settings_json(overrides);
    let deps = build_admit_dht_discovery_settings_deps(Default::default());
    let params = build_admit_dht_discovery_settings_params(Default::default());
    super::admit_dht_discovery_settings(&deps, params, payload)
        .expect("built DhtDiscoverySettingsOverrides satisfy all DHT settings invariants")
}

/// Persisted valid or malformed settings regression fixture replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtDiscoverySettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub label: &'static str,
    /// `true` when `payload` must be admitted; `false` when `payload` must be refused.
    pub expected_valid: bool,
    /// Untrusted JSON document replayed through [`super::admit_dht_discovery_settings`].
    pub payload: serde_json::Value,
}

/// Returns persisted valid and malformed [`DhtDiscoverySettingsRegressionCase`] fixtures replayed ahead of seeded generator runs.
#[must_use]
pub fn persisted_dht_discovery_settings_regression_cases() -> Vec<DhtDiscoverySettingsRegressionCase>
{
    let oversized_doc = "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES);
    let oversized_string = "s".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1));

    let mut too_many_keys_map = serde_json::Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        too_many_keys_map.insert(format!("key_{idx:02}"), serde_json::json!(1));
    }

    let too_many_bootstrap: Vec<String> = (0..=MAX_BOOTSTRAP_NODES)
        .map(|idx| format!("node-{idx}.dht.example:6881"))
        .collect();

    vec![
        DhtDiscoverySettingsRegressionCase {
            label: "valid-empty-object-defaults",
            expected_valid: true,
            payload: serde_json::json!({}),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "valid-explicit-min-extrema",
            expected_valid: true,
            payload: serde_json::json!({
                "schema_version": "v1",
                "bootstrap_nodes": ["127.0.0.1:1"],
                "query_fan_out": MIN_QUERY_FAN_OUT,
                "max_concurrent_lookups": MIN_MAX_CONCURRENT_LOOKUPS,
                "max_candidates_per_query": MIN_CANDIDATES_PER_SOURCE_LIMIT,
                "udp_bind_scope": "loopback_only",
                "udp_bind_port": MIN_EXPLICIT_UDP_BIND_PORT,
                "max_udp_datagram_bytes": MIN_UDP_DATAGRAM_BYTES,
                "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS,
                "retry_initial_backoff_millis": MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                "retry_backoff_ceiling_millis": MIN_RETRY_BACKOFF_CEILING_MILLIS,
                "max_retry_attempts": MIN_MAX_RETRY_ATTEMPTS,
            }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "valid-explicit-max-extrema-ipv6",
            expected_valid: true,
            payload: serde_json::json!({
                "schema_version": "v1",
                "bootstrap_nodes": ["[2001:db8::1]:65535"],
                "query_fan_out": MAX_QUERY_FAN_OUT,
                "max_concurrent_lookups": MAX_MAX_CONCURRENT_LOOKUPS,
                "max_candidates_per_query": MAX_CANDIDATES_PER_SOURCE_LIMIT,
                "udp_bind_scope": "dual_stack_unspecified",
                "udp_bind_port": MAX_UDP_BIND_PORT,
                "max_udp_datagram_bytes": MAX_UDP_DATAGRAM_BYTES,
                "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS,
                "retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                "retry_backoff_ceiling_millis": MAX_RETRY_BACKOFF_CEILING_MILLIS,
                "max_retry_attempts": MAX_MAX_RETRY_ATTEMPTS,
            }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-document-exceeds-size-limit",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": oversized_doc }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-document-not-object",
            expected_valid: false,
            payload: serde_json::json!(["router.bittorrent.com:6881"]),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-too-many-document-keys",
            expected_valid: false,
            payload: serde_json::Value::Object(too_many_keys_map),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-unknown-setting-key",
            expected_valid: false,
            payload: serde_json::json!({ "unexpected_option": true }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-oversized-schema-version-string",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": oversized_string }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-unsupported-schema-version",
            expected_valid: false,
            payload: serde_json::json!({ "schema_version": "v99" }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-empty-bootstrap-nodes",
            expected_valid: false,
            payload: serde_json::json!({ "bootstrap_nodes": [] }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-too-many-bootstrap-nodes",
            expected_valid: false,
            payload: serde_json::json!({ "bootstrap_nodes": too_many_bootstrap }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-invalid-bootstrap-endpoint",
            expected_valid: false,
            payload: serde_json::json!({ "bootstrap_nodes": ["router.bittorrent.com:0"] }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-unknown-udp-bind-scope",
            expected_valid: false,
            payload: serde_json::json!({ "udp_bind_scope": "wildcard_all" }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-privileged-udp-bind-port",
            expected_valid: false,
            payload: serde_json::json!({ "udp_bind_port": 53 }),
        },
        DhtDiscoverySettingsRegressionCase {
            label: "malformed-inverted-backoff-window",
            expected_valid: false,
            payload: serde_json::json!({
                "retry_initial_backoff_millis": 500,
                "retry_backoff_ceiling_millis": 250,
            }),
        },
    ]
}
