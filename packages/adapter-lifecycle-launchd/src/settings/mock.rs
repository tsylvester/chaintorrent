//! Test-support builders, valid and shrinking malformed `proptest` strategies, and persisted regression fixtures for [`super`].

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams, AdmitLaunchdSettingsValueDeps,
    AdmitLaunchdSettingsValueParams, DEFAULT_LAUNCHD_DOMAIN_TARGET,
    DEFAULT_LAUNCHD_LABEL_NAMESPACE, DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS,
    DEFAULT_LAUNCHD_LOCK_ROOT, DEFAULT_LAUNCHD_PLIST_ROOT, DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE,
    DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS,
    DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION,
    DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS, LaunchdDomainTarget, LaunchdLifecycleSettings,
    LaunchdRetryBackoffMode, LaunchdSettingsSchemaVersion, MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS,
    MAX_LAUNCHD_RETRY_BACKOFF_MILLIS, MAX_LAUNCHD_RETRY_MAX_ATTEMPTS,
    MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES, MAX_LAUNCHD_SETTINGS_OBJECT_KEYS,
    MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS, MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS,
    MIN_LAUNCHD_RETRY_BACKOFF_MILLIS, MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    ValidatedLaunchdSettingsFields,
};

/// Fieldless overrides struct for [`build_admit_launchd_settings_value_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsValueDepsOverrides {}

/// Builds [`AdmitLaunchdSettingsValueDeps`] for tests and fuzz harnesses.
#[must_use]
pub fn build_admit_launchd_settings_value_deps(
    _overrides: AdmitLaunchdSettingsValueDepsOverrides,
) -> AdmitLaunchdSettingsValueDeps {
    AdmitLaunchdSettingsValueDeps {}
}

/// Fieldless overrides struct for [`build_admit_launchd_settings_value_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsValueParamsOverrides {}

/// Builds [`AdmitLaunchdSettingsValueParams`] for tests and fuzz harnesses.
#[must_use]
pub fn build_admit_launchd_settings_value_params(
    _overrides: AdmitLaunchdSettingsValueParamsOverrides,
) -> AdmitLaunchdSettingsValueParams {
    AdmitLaunchdSettingsValueParams {}
}

/// Fieldless overrides struct for [`build_admit_launchd_settings_bytes_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsBytesDepsOverrides {}

/// Builds [`AdmitLaunchdSettingsBytesDeps`] for tests and fuzz harnesses.
#[must_use]
pub fn build_admit_launchd_settings_bytes_deps(
    _overrides: AdmitLaunchdSettingsBytesDepsOverrides,
) -> AdmitLaunchdSettingsBytesDeps {
    AdmitLaunchdSettingsBytesDeps {}
}

/// Fieldless overrides struct for [`build_admit_launchd_settings_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsBytesParamsOverrides {}

/// Builds [`AdmitLaunchdSettingsBytesParams`] for tests and fuzz harnesses.
#[must_use]
pub fn build_admit_launchd_settings_bytes_params(
    _overrides: AdmitLaunchdSettingsBytesParamsOverrides,
) -> AdmitLaunchdSettingsBytesParams {
    AdmitLaunchdSettingsBytesParams {}
}

/// Overrides for [`build_launchd_lifecycle_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchdLifecycleSettingsOverrides {
    /// Optional schema version override.
    pub schema_version: Option<LaunchdSettingsSchemaVersion>,
    /// Optional domain target override.
    pub domain_target: Option<LaunchdDomainTarget>,
    /// Optional label namespace override.
    pub label_namespace: Option<String>,
    /// Optional plist root override.
    pub plist_root: Option<String>,
    /// Optional lock root override.
    pub lock_root: Option<String>,
    /// Optional supervisor deadline override in milliseconds.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional lock lease TTL override in milliseconds.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional retry backoff mode override.
    pub retry_backoff_mode: Option<LaunchdRetryBackoffMode>,
    /// Optional retry max attempts override.
    pub retry_max_attempts: Option<u32>,
    /// Optional initial retry backoff override in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional maximum retry backoff override in milliseconds.
    pub retry_max_backoff_millis: Option<u64>,
}

/// Builds a validated [`LaunchdLifecycleSettings`] from declared defaults and caller overrides.
#[must_use]
pub fn build_launchd_lifecycle_settings(
    overrides: LaunchdLifecycleSettingsOverrides,
) -> LaunchdLifecycleSettings {
    let retry_backoff_mode = overrides
        .retry_backoff_mode
        .unwrap_or(DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE);
    let default_attempts = match retry_backoff_mode {
        LaunchdRetryBackoffMode::BoundedExponential => DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS,
        LaunchdRetryBackoffMode::Disabled => 0,
    };
    LaunchdLifecycleSettings::from_validated(ValidatedLaunchdSettingsFields {
        schema_version: overrides
            .schema_version
            .unwrap_or(DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION),
        domain_target: overrides
            .domain_target
            .unwrap_or(DEFAULT_LAUNCHD_DOMAIN_TARGET),
        label_namespace: overrides
            .label_namespace
            .unwrap_or_else(|| DEFAULT_LAUNCHD_LABEL_NAMESPACE.to_owned()),
        plist_root: overrides
            .plist_root
            .unwrap_or_else(|| DEFAULT_LAUNCHD_PLIST_ROOT.to_owned()),
        lock_root: overrides
            .lock_root
            .unwrap_or_else(|| DEFAULT_LAUNCHD_LOCK_ROOT.to_owned()),
        supervisor_deadline_millis: overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS),
        lock_lease_ttl_millis: overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS),
        retry_backoff_mode,
        retry_max_attempts: overrides.retry_max_attempts.unwrap_or(default_attempts),
        retry_initial_backoff_millis: overrides
            .retry_initial_backoff_millis
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_max_backoff_millis: overrides
            .retry_max_backoff_millis
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS),
    })
}

/// Overrides for [`build_valid_launchd_settings_json_value`] and [`build_valid_launchd_settings_json_bytes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidLaunchdSettingsJsonOverrides {
    /// Optional `"schema_version"` string override.
    pub schema_version: Option<String>,
    /// Optional `"domain_target"` string override.
    pub domain_target: Option<String>,
    /// Optional `"label_namespace"` string override.
    pub label_namespace: Option<String>,
    /// Optional `"plist_root"` string override.
    pub plist_root: Option<String>,
    /// Optional `"lock_root"` string override.
    pub lock_root: Option<String>,
    /// Optional `"supervisor_deadline_millis"` override.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional `"lock_lease_ttl_millis"` override.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional `"retry_backoff_mode"` string override.
    pub retry_backoff_mode: Option<String>,
    /// Optional `"retry_max_attempts"` override.
    pub retry_max_attempts: Option<u64>,
    /// Optional `"retry_initial_backoff_millis"` override.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional `"retry_max_backoff_millis"` override.
    pub retry_max_backoff_millis: Option<u64>,
}

/// Builds a valid `serde_json::Value` document from declared defaults and caller overrides.
#[must_use]
pub fn build_valid_launchd_settings_json_value(
    overrides: ValidLaunchdSettingsJsonOverrides,
) -> Value {
    let mode_str = overrides
        .retry_backoff_mode
        .unwrap_or_else(|| DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE.name().to_owned());
    let default_attempts = if mode_str == LaunchdRetryBackoffMode::Disabled.name() {
        0_u64
    } else {
        u64::from(DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS)
    };
    json!({
        "schema_version": overrides
            .schema_version
            .unwrap_or_else(|| DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION.name().to_owned()),
        "domain_target": overrides
            .domain_target
            .unwrap_or_else(|| DEFAULT_LAUNCHD_DOMAIN_TARGET.name().to_owned()),
        "label_namespace": overrides
            .label_namespace
            .unwrap_or_else(|| DEFAULT_LAUNCHD_LABEL_NAMESPACE.to_owned()),
        "plist_root": overrides
            .plist_root
            .unwrap_or_else(|| DEFAULT_LAUNCHD_PLIST_ROOT.to_owned()),
        "lock_root": overrides
            .lock_root
            .unwrap_or_else(|| DEFAULT_LAUNCHD_LOCK_ROOT.to_owned()),
        "supervisor_deadline_millis": overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS),
        "lock_lease_ttl_millis": overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS),
        "retry_backoff_mode": mode_str,
        "retry_max_attempts": overrides.retry_max_attempts.unwrap_or(default_attempts),
        "retry_initial_backoff_millis": overrides
            .retry_initial_backoff_millis
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS),
        "retry_max_backoff_millis": overrides
            .retry_max_backoff_millis
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS),
    })
}

/// Builds valid UTF-8 JSON bytes from declared defaults and caller overrides.
#[must_use]
pub fn build_valid_launchd_settings_json_bytes(
    overrides: ValidLaunchdSettingsJsonOverrides,
) -> Vec<u8> {
    let value = build_valid_launchd_settings_json_value(overrides);
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec())
}

/// Persisted deterministic regression fixture for untrusted settings admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchdSettingsRegressionCase {
    /// Stable human-readable fixture identifier.
    pub name: &'static str,
    /// Raw untrusted configuration bytes expected to fail closed.
    pub raw_bytes: &'static [u8],
}

/// Persisted minimal regression fixtures covering malformed syntax, bounds, paths, and cross-field refusals.
pub const LAUNCHD_SETTINGS_REGRESSION_CASES: &[LaunchdSettingsRegressionCase] = &[
    LaunchdSettingsRegressionCase {
        name: "empty_bytes_malformed_json",
        raw_bytes: b"",
    },
    LaunchdSettingsRegressionCase {
        name: "invalid_utf8_malformed_json",
        raw_bytes: &[0xFF, 0xFE, 0xFD],
    },
    LaunchdSettingsRegressionCase {
        name: "root_array_not_object",
        raw_bytes: b"[1,2,3]",
    },
    LaunchdSettingsRegressionCase {
        name: "excessive_nesting_depth",
        raw_bytes: br#"{"schema_version":{"a":{"b":{"c":"v1"}}}}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "unknown_top_level_key",
        raw_bytes: br#"{"unexpected_key":"value"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "invalid_field_type_deadline",
        raw_bytes: br#"{"supervisor_deadline_millis":"15000"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "unknown_domain_target_spelling",
        raw_bytes: br#"{"domain_target":"invalid_target"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "invalid_label_namespace_dotdot",
        raw_bytes: br#"{"label_namespace":"org..chaintorrent"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "invalid_plist_root_bare_slash",
        raw_bytes: br#"{"plist_root":"/"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "invalid_lock_root_traversal",
        raw_bytes: br#"{"lock_root":"/var/run/../locks"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "coinciding_nested_plist_and_lock_roots",
        raw_bytes: br#"{"plist_root":"/var/run/chaintorrent","lock_root":"/var/run/chaintorrent/locks"}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "deadline_below_minimum",
        raw_bytes: br#"{"supervisor_deadline_millis":499}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "lease_ttl_below_minimum",
        raw_bytes: br#"{"lock_lease_ttl_millis":999}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "retry_attempts_above_maximum",
        raw_bytes: br#"{"retry_max_attempts":9}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "inconsistent_disabled_mode_nonzero_attempts",
        raw_bytes: br#"{"retry_backoff_mode":"disabled","retry_max_attempts":1}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "retry_initial_backoff_below_minimum",
        raw_bytes: br#"{"retry_initial_backoff_millis":49}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "inverted_retry_backoff_bounds",
        raw_bytes: br#"{"retry_initial_backoff_millis":5000,"retry_max_backoff_millis":1000}"#,
    },
    LaunchdSettingsRegressionCase {
        name: "retry_max_backoff_exceeds_deadline",
        raw_bytes: br#"{"supervisor_deadline_millis":1000,"retry_initial_backoff_millis":100,"retry_max_backoff_millis":2000}"#,
    },
];

/// Seeded `proptest` strategy generating valid macOS `launchd` settings JSON values across all domain targets, retry modes, boundary extremes, and omitted-field defaults.
pub fn arb_launchd_settings_json_value() -> BoxedStrategy<Value> {
    let minimal_empty = Just(json!({}));
    let disabled_omitted_attempts = prop_oneof![
        Just(json!({
            "domain_target": LaunchdDomainTarget::SystemDaemon.name(),
            "retry_backoff_mode": LaunchdRetryBackoffMode::Disabled.name(),
        })),
        Just(json!({
            "domain_target": LaunchdDomainTarget::UserAgent.name(),
            "retry_backoff_mode": LaunchdRetryBackoffMode::Disabled.name(),
        })),
        Just(json!({
            "domain_target": LaunchdDomainTarget::SystemDaemonAndUserAgent.name(),
            "retry_backoff_mode": LaunchdRetryBackoffMode::Disabled.name(),
        })),
    ];
    let boundary_extremes = prop_oneof![
        Just(build_valid_launchd_settings_json_value(
            ValidLaunchdSettingsJsonOverrides {
                domain_target: Some(LaunchdDomainTarget::SystemDaemon.name().to_owned()),
                label_namespace: Some("a.b".to_owned()),
                plist_root: Some("/p".to_owned()),
                lock_root: Some("/l".to_owned()),
                supervisor_deadline_millis: Some(MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS),
                lock_lease_ttl_millis: Some(MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS),
                retry_backoff_mode: Some(
                    LaunchdRetryBackoffMode::BoundedExponential
                        .name()
                        .to_owned()
                ),
                retry_max_attempts: Some(1),
                retry_initial_backoff_millis: Some(MIN_LAUNCHD_RETRY_BACKOFF_MILLIS),
                retry_max_backoff_millis: Some(MIN_LAUNCHD_RETRY_BACKOFF_MILLIS),
                ..ValidLaunchdSettingsJsonOverrides::default()
            }
        )),
        Just(build_valid_launchd_settings_json_value(
            ValidLaunchdSettingsJsonOverrides {
                domain_target: Some(
                    LaunchdDomainTarget::SystemDaemonAndUserAgent
                        .name()
                        .to_owned()
                ),
                label_namespace: Some(
                    "org.chaintorrent.launchd.prod.node01.max-len-ns1".to_owned()
                ),
                plist_root: Some("/Library/LaunchDaemons/chaintorrent".to_owned()),
                lock_root: Some("/var/run/chaintorrent/locks".to_owned()),
                supervisor_deadline_millis: Some(MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS),
                lock_lease_ttl_millis: Some(MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS),
                retry_backoff_mode: Some(
                    LaunchdRetryBackoffMode::BoundedExponential
                        .name()
                        .to_owned()
                ),
                retry_max_attempts: Some(u64::from(MAX_LAUNCHD_RETRY_MAX_ATTEMPTS)),
                retry_initial_backoff_millis: Some(MAX_LAUNCHD_RETRY_BACKOFF_MILLIS),
                retry_max_backoff_millis: Some(MAX_LAUNCHD_RETRY_BACKOFF_MILLIS),
                ..ValidLaunchdSettingsJsonOverrides::default()
            }
        )),
    ];
    let parameterized = (
        0_usize..LaunchdDomainTarget::ALL.len(),
        0_usize..LaunchdRetryBackoffMode::ALL.len(),
        MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS..=MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
        MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS..=MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS,
        1_u64..=u64::from(MAX_LAUNCHD_RETRY_MAX_ATTEMPTS),
        MIN_LAUNCHD_RETRY_BACKOFF_MILLIS..=MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    )
        .prop_map(
            |(target_idx, mode_idx, deadline, lease_ttl, attempts, base_backoff)| {
                let target = LaunchdDomainTarget::ALL
                    .get(target_idx)
                    .copied()
                    .unwrap_or(DEFAULT_LAUNCHD_DOMAIN_TARGET);
                let mode = LaunchdRetryBackoffMode::ALL
                    .get(mode_idx)
                    .copied()
                    .unwrap_or(DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE);
                let retry_attempts = match mode {
                    LaunchdRetryBackoffMode::BoundedExponential => attempts,
                    LaunchdRetryBackoffMode::Disabled => 0,
                };
                let max_backoff = base_backoff
                    .saturating_add(50)
                    .min(MAX_LAUNCHD_RETRY_BACKOFF_MILLIS)
                    .min(deadline);
                let initial_backoff = base_backoff.min(max_backoff);
                build_valid_launchd_settings_json_value(ValidLaunchdSettingsJsonOverrides {
                    domain_target: Some(target.name().to_owned()),
                    supervisor_deadline_millis: Some(deadline),
                    lock_lease_ttl_millis: Some(lease_ttl),
                    retry_backoff_mode: Some(mode.name().to_owned()),
                    retry_max_attempts: Some(retry_attempts),
                    retry_initial_backoff_millis: Some(initial_backoff),
                    retry_max_backoff_millis: Some(max_backoff),
                    ..ValidLaunchdSettingsJsonOverrides::default()
                })
            },
        );
    prop_oneof![
        minimal_empty,
        disabled_omitted_attempts,
        boundary_extremes,
        parameterized,
    ]
    .boxed()
}

/// Seeded `proptest` strategy generating valid UTF-8 JSON byte documents for macOS `launchd` settings.
pub fn arb_launchd_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    arb_launchd_settings_json_value()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()))
        .boxed()
}

/// Shrinking `proptest` strategy synthesizing malformed `serde_json::Value` payloads across every refusal class.
pub fn arb_malformed_launchd_settings_json_value() -> BoxedStrategy<Value> {
    let too_many_keys = Just({
        let mut map = Map::new();
        for idx in 0..MAX_LAUNCHD_SETTINGS_OBJECT_KEYS.saturating_add(1) {
            map.insert(format!("extra_key_{idx}"), Value::String("x".to_owned()));
        }
        Value::Object(map)
    });
    let oversized_value = Just(json!({
        "label_namespace": "a".repeat(MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES.saturating_add(32)),
    }));
    prop_oneof![
        Just(json!(null)),
        Just(json!(true)),
        Just(json!(42)),
        Just(json!("not_an_object")),
        Just(json!([1, 2, 3])),
        Just(json!({"a": {"b": {"c": {"d": 1}}}})),
        oversized_value,
        too_many_keys,
        Just(json!({"unknown_key": "v"})),
        Just(json!({"schema_version": 1})),
        Just(json!({"schema_version": "v2"})),
        Just(json!({"domain_target": "unknown_target"})),
        Just(json!({"retry_backoff_mode": "linear"})),
        Just(json!({"supervisor_deadline_millis": -5})),
        Just(json!({"supervisor_deadline_millis": 1.5})),
        Just(json!({"label_namespace": "ab"})),
        Just(json!({"label_namespace": "Org.Invalid"})),
        Just(json!({"label_namespace": "org..double"})),
        Just(json!({"label_namespace": "org.-bad"})),
        Just(json!({"plist_root": "/"})),
        Just(json!({"plist_root": "relative/path"})),
        Just(json!({"plist_root": "/Library/LaunchAgents/"})),
        Just(json!({"plist_root": "/Library//LaunchAgents"})),
        Just(json!({"plist_root": "/Library/../LaunchAgents"})),
        Just(json!({"lock_root": "/var/run/chaintorrent\0locks"})),
        Just(json!({"lock_root": "/var/run/chaintorrent\\locks"})),
        Just(json!({
            "plist_root": "/var/run/shared",
            "lock_root": "/var/run/shared",
        })),
        Just(json!({
            "plist_root": "/var/run/shared",
            "lock_root": "/var/run/shared/locks",
        })),
        Just(json!({
            "plist_root": "/var/run/shared/plists",
            "lock_root": "/var/run/shared",
        })),
        Just(json!({"supervisor_deadline_millis": MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS.saturating_sub(1)})),
        Just(json!({"supervisor_deadline_millis": MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS.saturating_add(1)})),
        Just(json!({"lock_lease_ttl_millis": MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS.saturating_sub(1)})),
        Just(json!({"lock_lease_ttl_millis": MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS.saturating_add(1)})),
        Just(json!({"retry_max_attempts": u64::from(MAX_LAUNCHD_RETRY_MAX_ATTEMPTS).saturating_add(1)})),
        Just(json!({"retry_backoff_mode": "disabled", "retry_max_attempts": 2})),
        Just(json!({"retry_backoff_mode": "bounded_exponential", "retry_max_attempts": 0})),
        Just(json!({"retry_initial_backoff_millis": MIN_LAUNCHD_RETRY_BACKOFF_MILLIS.saturating_sub(1)})),
        Just(json!({"retry_max_backoff_millis": MAX_LAUNCHD_RETRY_BACKOFF_MILLIS.saturating_add(1)})),
        Just(json!({
            "retry_initial_backoff_millis": 4_000,
            "retry_max_backoff_millis": 1_000,
        })),
        Just(json!({
            "supervisor_deadline_millis": 1_000,
            "retry_initial_backoff_millis": 100,
            "retry_max_backoff_millis": 2_000,
        })),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy synthesizing malformed raw byte payloads across every refusal class.
pub fn arb_malformed_launchd_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let oversized_bytes = Just(vec![
        b' ';
        MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES.saturating_add(1)
    ]);
    let raw_syntax = prop_oneof![
        Just(Vec::new()),
        Just(vec![0xFF, 0xFE, 0xFD]),
        Just(b"{".to_vec()),
        Just(br#"{"schema_version":}"#.to_vec()),
        oversized_bytes,
    ];
    let serialized_values = arb_malformed_launchd_settings_json_value()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec()));
    prop_oneof![raw_syntax, serialized_values].boxed()
}
