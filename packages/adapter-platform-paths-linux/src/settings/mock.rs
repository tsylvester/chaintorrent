//! Reusable `test-support` builders (`*Overrides` and `build_*`), shrinking malformed-settings `proptest` generator, and persisted fuzz regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MILLIS,
    MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsTransientFailureClass, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootPathByteLimitConstructorParamsOverrides,
    build_platform_paths_call_bounds, build_store_root_path_byte_limit,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitLinuxPlatformPathsSettingsBytesDeps, AdmitLinuxPlatformPathsSettingsBytesParams,
    AdmitLinuxPlatformPathsSettingsDeps, AdmitLinuxPlatformPathsSettingsParams,
    DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS, DEFAULT_LINUX_MAX_PATH_BYTES,
    DEFAULT_LINUX_MAX_RETRY_ATTEMPTS, DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
    LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, LinuxPlatformPathsSettings,
    LinuxPlatformPathsSettingsConstructorParams, LinuxStoreRootOverridePath,
    LinuxStoreRootOverridePathConstructorParams, MAX_SETTINGS_JSON_ARRAY_LEN,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES,
    MAX_SETTINGS_JSON_STRING_BYTES, ValidatedLinuxPlatformPathsSettingsNoOverridesParams,
};

const DEFAULT_OVERRIDE_PATH: &str = "/var/lib/chaintorrent/config";

/// Persisted malformed-settings regression fixtures reduced from boundary intake fuzzing and replayed by unit tests (`XA-01`).
pub const FUZZ_REGRESSION_FIXTURES: &[&[u8]] = &[
    b"",
    b"{",
    b"\xFF\xFE\xFD",
    b"null",
    b"[]",
    b"{}",
    br#"{"schema_version":0}"#,
    br#"{"schema_version":1,"unknown_key":true}"#,
    br#"{"schema_version":1,"call_bounds":{"deadline_millis":10}}"#,
    br#"{"schema_version":1,"call_bounds":{"max_retry_attempts":0,"retry_base_backoff_millis":50}}"#,
    br#"{"schema_version":1,"call_bounds":{"retryable_transient_failures":["os_environment_lookup_busy","os_environment_lookup_busy"]}}"#,
    br#"{"schema_version":1,"store_root_overrides":{"config":"/var/lib/ct","job_store":"/var/lib/ct/jobs"}}"#,
    br#"{"schema_version":1,"store_root_overrides":{"config":"/"}}"#,
    br#"{"schema_version":1,"store_root_overrides":{"config":"/var/lib/../etc"}}"#,
    br#"{"schema_version":1,"a":{"b":{"c":{"d":1}}}}"#,
];

/// Optional field overrides for [`build_linux_store_root_override_path_constructor_params`] and [`build_linux_store_root_override_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxStoreRootOverridePathConstructorParamsOverrides {
    /// Optional replacement [`StoreRootKind`].
    pub store_root: Option<StoreRootKind>,
    /// Optional replacement raw canonical POSIX path string.
    pub raw_path: Option<String>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
}

/// Builds a valid [`LinuxStoreRootOverridePathConstructorParams`] defaulting to `Config`, `"/var/lib/chaintorrent/config"`, and `DEFAULT_LINUX_MAX_PATH_BYTES`.
#[must_use]
pub fn build_linux_store_root_override_path_constructor_params(
    overrides: LinuxStoreRootOverridePathConstructorParamsOverrides,
) -> LinuxStoreRootOverridePathConstructorParams {
    LinuxStoreRootOverridePathConstructorParams {
        store_root: overrides.store_root.unwrap_or(StoreRootKind::Config),
        raw_path: overrides
            .raw_path
            .unwrap_or_else(|| DEFAULT_OVERRIDE_PATH.to_owned()),
        path_byte_limit: overrides.path_byte_limit.unwrap_or_else(|| {
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: DEFAULT_LINUX_MAX_PATH_BYTES,
            })
            .expect("DEFAULT_LINUX_MAX_PATH_BYTES is within StoreRootPathByteLimit bounds")
        }),
    }
}

/// Builds a validated [`LinuxStoreRootOverridePath`] via [`LinuxStoreRootOverridePath::try_new`].
#[must_use]
pub fn build_linux_store_root_override_path(
    overrides: LinuxStoreRootOverridePathConstructorParamsOverrides,
) -> LinuxStoreRootOverridePath {
    LinuxStoreRootOverridePath::try_new(build_linux_store_root_override_path_constructor_params(
        overrides,
    ))
    .expect("built LinuxStoreRootOverridePathConstructorParams satisfy POSIX canonical path rules")
}

/// Optional field overrides for [`build_linux_platform_paths_settings_constructor_params`] and [`build_linux_platform_paths_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<u16>,
    /// Optional replacement raw path-byte ceiling.
    pub max_path_bytes: Option<u16>,
    /// Optional replacement call-bounds constructor params.
    pub call_bounds: Option<PlatformPathsCallBoundsConstructorParams>,
    /// Optional replacement raw store-root override map.
    pub store_root_overrides: Option<BTreeMap<StoreRootKind, String>>,
}

/// Builds a valid [`LinuxPlatformPathsSettingsConstructorParams`] defaulting to schema version `1`, declared Linux defaults, and empty overrides.
#[must_use]
pub fn build_linux_platform_paths_settings_constructor_params(
    overrides: LinuxPlatformPathsSettingsConstructorParamsOverrides,
) -> LinuxPlatformPathsSettingsConstructorParams {
    LinuxPlatformPathsSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION),
        max_path_bytes: overrides
            .max_path_bytes
            .unwrap_or(DEFAULT_LINUX_MAX_PATH_BYTES),
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: DEFAULT_LINUX_MAX_RETRY_ATTEMPTS,
                retry_base_backoff_millis: DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
                retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
                    .into_iter()
                    .collect(),
            }
        }),
        store_root_overrides: overrides.store_root_overrides.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_validated_linux_platform_paths_settings_no_overrides_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedLinuxPlatformPathsSettingsNoOverridesParamsOverrides {
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
    /// Optional replacement validated [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
}

/// Builds a valid [`ValidatedLinuxPlatformPathsSettingsNoOverridesParams`] defaulting to declared Linux bounds.
#[must_use]
pub fn build_validated_linux_platform_paths_settings_no_overrides_params(
    overrides: ValidatedLinuxPlatformPathsSettingsNoOverridesParamsOverrides,
) -> ValidatedLinuxPlatformPathsSettingsNoOverridesParams {
    ValidatedLinuxPlatformPathsSettingsNoOverridesParams {
        path_byte_limit: overrides.path_byte_limit.unwrap_or_else(|| {
            build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
                max_path_bytes: Some(DEFAULT_LINUX_MAX_PATH_BYTES),
            })
        }),
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_platform_paths_call_bounds(
                platform_paths_port::declaration::PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS),
                    max_retry_attempts: Some(DEFAULT_LINUX_MAX_RETRY_ATTEMPTS),
                    retry_base_backoff_millis: Some(DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS),
                    retryable_transient_failures: Some(
                        PlatformPathsTransientFailureClass::ALL
                            .into_iter()
                            .collect(),
                    ),
                },
            )
        }),
    }
}

/// Builds a validated [`LinuxPlatformPathsSettings`] via [`LinuxPlatformPathsSettings::try_new`].
#[must_use]
pub fn build_linux_platform_paths_settings(
    overrides: LinuxPlatformPathsSettingsConstructorParamsOverrides,
) -> LinuxPlatformPathsSettings {
    LinuxPlatformPathsSettings::try_new(build_linux_platform_paths_settings_constructor_params(
        overrides,
    ))
    .expect("built LinuxPlatformPathsSettingsConstructorParams satisfy all Linux settings bounds")
}

/// Builds a valid full Linux platform-paths settings JSON document carrying schema version `1`, explicit Linux defaults, and pairwise distinct non-overlapping overrides.
#[must_use]
pub fn build_valid_linux_platform_paths_settings_json() -> Value {
    json!({
        "schema_version": LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        "max_path_bytes": DEFAULT_LINUX_MAX_PATH_BYTES,
        "call_bounds": {
            "deadline_millis": DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
            "max_retry_attempts": DEFAULT_LINUX_MAX_RETRY_ATTEMPTS,
            "retry_base_backoff_millis": DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
            "retryable_transient_failures": [
                "os_environment_lookup_busy",
                "platform_directory_api_temporarily_unavailable"
            ]
        },
        "store_root_overrides": {
            "config": "/var/lib/chaintorrent/config",
            "plaintext_cas": "/var/lib/chaintorrent/cas",
            "ciphertext_store": "/var/lib/chaintorrent/ciphertext",
            "job_store": "/var/lib/chaintorrent/jobs",
            "logs_and_metrics": "/var/lib/chaintorrent/logs",
            "temporary": "/run/chaintorrent/tmp"
        }
    })
}

/// Optional field overrides for [`build_admit_linux_platform_paths_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsDepsOverrides {}

/// Builds [`AdmitLinuxPlatformPathsSettingsDeps`].
#[must_use]
pub const fn build_admit_linux_platform_paths_settings_deps(
    _overrides: AdmitLinuxPlatformPathsSettingsDepsOverrides,
) -> AdmitLinuxPlatformPathsSettingsDeps {
    AdmitLinuxPlatformPathsSettingsDeps {}
}

/// Optional field overrides for [`build_admit_linux_platform_paths_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsParamsOverrides {}

/// Builds [`AdmitLinuxPlatformPathsSettingsParams`].
#[must_use]
pub const fn build_admit_linux_platform_paths_settings_params(
    _overrides: AdmitLinuxPlatformPathsSettingsParamsOverrides,
) -> AdmitLinuxPlatformPathsSettingsParams {
    AdmitLinuxPlatformPathsSettingsParams {}
}

/// Optional field overrides for [`build_admit_linux_platform_paths_settings_bytes_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsBytesDepsOverrides {}

/// Builds [`AdmitLinuxPlatformPathsSettingsBytesDeps`].
#[must_use]
pub const fn build_admit_linux_platform_paths_settings_bytes_deps(
    _overrides: AdmitLinuxPlatformPathsSettingsBytesDepsOverrides,
) -> AdmitLinuxPlatformPathsSettingsBytesDeps {
    AdmitLinuxPlatformPathsSettingsBytesDeps {}
}

/// Optional field overrides for [`build_admit_linux_platform_paths_settings_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitLinuxPlatformPathsSettingsBytesParamsOverrides {}

/// Builds [`AdmitLinuxPlatformPathsSettingsBytesParams`].
#[must_use]
pub const fn build_admit_linux_platform_paths_settings_bytes_params(
    _overrides: AdmitLinuxPlatformPathsSettingsBytesParamsOverrides,
) -> AdmitLinuxPlatformPathsSettingsBytesParams {
    AdmitLinuxPlatformPathsSettingsBytesParams {}
}

fn serialize_json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serde_json::Value serializes cleanly to UTF-8 JSON bytes")
}

/// Shrinking `proptest` strategy producing bounded malformed Linux platform-paths settings byte payloads covering every refusal class (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
pub fn arb_malformed_linux_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let oversized_bytes = (1_usize..=64_usize).prop_map(|extra| {
        let len = MAX_SETTINGS_JSON_BYTES.saturating_add(extra);
        vec![b' '; len]
    });

    let malformed_syntax = prop_oneof![
        Just(Vec::new()),
        Just(b"{".to_vec()),
        Just(b"{\"schema_version\":".to_vec()),
        Just(vec![0xFF, 0xFE, 0xFD]),
        Just(b"not-json".to_vec()),
    ];

    let structural_ceilings = prop_oneof![
        // Depth > MAX_SETTINGS_JSON_DEPTH (5 levels)
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "a": {"b": {"c": {"d": 1}}}})
        )),
        // Nodes > MAX_SETTINGS_JSON_NODES
        Just({
            let mut root = Map::new();
            let mut arr_idx: usize = 0;
            while arr_idx < 10 {
                let items: Vec<Value> = (0_usize..MAX_SETTINGS_JSON_ARRAY_LEN)
                    .map(|n| json!(n))
                    .collect();
                let _ = root.insert(format!("k{arr_idx}"), Value::Array(items));
                arr_idx = arr_idx.saturating_add(1);
            }
            const {
                assert!(MAX_SETTINGS_JSON_NODES < 80);
            }
            serialize_json_bytes(&Value::Object(root))
        }),
        // Keys > MAX_SETTINGS_JSON_KEYS_PER_OBJECT
        Just({
            let mut root = Map::new();
            let target = MAX_SETTINGS_JSON_KEYS_PER_OBJECT.saturating_add(1);
            for idx in 0..target {
                let _ = root.insert(format!("k{idx}"), json!(idx));
            }
            serialize_json_bytes(&Value::Object(root))
        }),
        // String bytes > MAX_SETTINGS_JSON_STRING_BYTES
        Just({
            let oversized = "a".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
            serialize_json_bytes(&json!({"schema_version": 1, "extra": oversized}))
        }),
        // Array length > MAX_SETTINGS_JSON_ARRAY_LEN
        Just({
            let target = MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1);
            let items: Vec<Value> = (0..target)
                .map(|_| json!("os_environment_lookup_busy"))
                .collect();
            serialize_json_bytes(&json!({
                "schema_version": 1,
                "call_bounds": {"retryable_transient_failures": items}
            }))
        }),
    ];

    let non_object_roots = prop_oneof![
        Just(b"null".to_vec()),
        Just(b"true".to_vec()),
        Just(b"42".to_vec()),
        Just(b"\"text\"".to_vec()),
        Just(b"[1,2,3]".to_vec()),
    ];

    let schema_and_key_errors = prop_oneof![
        Just(serialize_json_bytes(&json!({}))),
        (2_u16..=10_u16).prop_map(|v| serialize_json_bytes(&json!({"schema_version": v}))),
        Just(serialize_json_bytes(&json!({"schema_version": 0}))),
        Just(serialize_json_bytes(&json!({"schema_version": "1"}))),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "unknown": 1})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "max_path_bytes": "bad"})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": []})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": []})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"bogus": 1}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"deadline_millis": "fast"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 300}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"retry_base_backoff_millis": -1}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": [1]}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": ["unknown_class"]}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": ["os_environment_lookup_busy", "os_environment_lookup_busy"]}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"unknown_root": "/var/lib/ct"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": 123}})
        )),
    ];

    let domain_bounds_errors = prop_oneof![
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "max_path_bytes": MIN_STORE_ROOT_PATH_BYTES.saturating_sub(1)
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "max_path_bytes": MAX_STORE_ROOT_PATH_BYTES.saturating_add(1)
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"deadline_millis": MIN_DISCOVERY_DEADLINE_MILLIS.saturating_sub(1)}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"deadline_millis": MAX_DISCOVERY_DEADLINE_MILLIS.saturating_add(1)}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"max_retry_attempts": MAX_DISCOVERY_RETRY_ATTEMPTS.saturating_add(1)}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"max_retry_attempts": 0, "retry_base_backoff_millis": MIN_RETRY_BACKOFF_MILLIS}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"max_retry_attempts": 1, "retry_base_backoff_millis": MAX_RETRY_BACKOFF_MILLIS.saturating_add(1)}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {"max_retry_attempts": 1, "retryable_transient_failures": []}
        }))),
    ];

    let path_and_overlap_errors = prop_oneof![
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": ""}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "relative/path"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var/\u{0000}bad"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var/\u{0007}bad"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var/lib/"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var//lib"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var/./lib"}})
        )),
        Just(serialize_json_bytes(
            &json!({"schema_version": 1, "store_root_overrides": {"config": "/var/../lib"}})
        )),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "max_path_bytes": MIN_STORE_ROOT_PATH_BYTES,
            "store_root_overrides": {"config": "/var/lib/chaintorrent/config"}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "store_root_overrides": {"config": "/var/lib/ct/shared", "job_store": "/var/lib/ct/shared"}
        }))),
        Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "store_root_overrides": {"config": "/var/lib/ct", "job_store": "/var/lib/ct/jobs"}
        }))),
    ];

    prop_oneof![
        oversized_bytes,
        malformed_syntax,
        structural_ceilings,
        non_object_roots,
        schema_and_key_errors,
        domain_bounds_errors,
        path_and_overlap_errors,
    ]
    .boxed()
}
