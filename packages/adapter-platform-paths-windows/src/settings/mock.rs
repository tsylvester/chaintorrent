//! Reusable `test-support` builders (`*Overrides`, `build_*`), shrinking `proptest` malformed-settings generator, and persisted fuzz regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS, MAX_STORE_ROOT_PATH_BYTES,
    MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS, MIN_STORE_ROOT_PATH_BYTES,
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsTransientFailureClass,
    StoreRootKind, StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParamsOverrides,
    build_platform_paths_call_bounds, build_platform_paths_call_bounds_constructor_params,
    build_store_root_path_byte_limit,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitWindowsPlatformPathsSettingsBytesDeps, AdmitWindowsPlatformPathsSettingsBytesParams,
    AdmitWindowsPlatformPathsSettingsDeps, AdmitWindowsPlatformPathsSettingsParams,
    DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_WINDOWS_MAX_PATH_BYTES,
    DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS, DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
    MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    ValidatedWindowsPlatformPathsSettingsNoOverridesParams,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
    WindowsPlatformPathsSettingsConstructorParams, WindowsStoreRootOverridePath,
    WindowsStoreRootOverridePathConstructorParams,
};

const DEFAULT_OVERRIDE_PATH: &str = r"C:\ChainTorrent\Config";

/// Optional field overrides for [`build_windows_store_root_override_path_constructor_params`] and [`build_windows_store_root_override_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsStoreRootOverridePathConstructorParamsOverrides {
    /// Optional replacement [`StoreRootKind`].
    pub store_root: Option<StoreRootKind>,
    /// Optional replacement raw Windows drive-letter path string.
    pub raw_path: Option<String>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
}

/// Builds a valid [`WindowsStoreRootOverridePathConstructorParams`] defaulting to `Config`, `C:\ChainTorrent\Config`, and `DEFAULT_WINDOWS_MAX_PATH_BYTES`.
#[must_use]
pub fn build_windows_store_root_override_path_constructor_params(
    overrides: WindowsStoreRootOverridePathConstructorParamsOverrides,
) -> WindowsStoreRootOverridePathConstructorParams {
    WindowsStoreRootOverridePathConstructorParams {
        store_root: overrides.store_root.unwrap_or(StoreRootKind::Config),
        raw_path: overrides
            .raw_path
            .unwrap_or_else(|| String::from(DEFAULT_OVERRIDE_PATH)),
        path_byte_limit: overrides.path_byte_limit.unwrap_or_else(|| {
            build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
                max_path_bytes: Some(DEFAULT_WINDOWS_MAX_PATH_BYTES),
            })
        }),
    }
}

/// Builds a validated [`WindowsStoreRootOverridePath`] via [`WindowsStoreRootOverridePath::try_new`].
#[must_use]
pub fn build_windows_store_root_override_path(
    overrides: WindowsStoreRootOverridePathConstructorParamsOverrides,
) -> WindowsStoreRootOverridePath {
    WindowsStoreRootOverridePath::try_new(
        build_windows_store_root_override_path_constructor_params(overrides),
    )
    .expect("built WindowsStoreRootOverridePathConstructorParams satisfy Windows path invariants")
}

/// Optional field overrides for [`build_windows_platform_paths_settings_constructor_params`] and [`build_windows_platform_paths_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsSettingsConstructorParamsOverrides {
    /// Optional replacement settings schema version.
    pub schema_version: Option<u16>,
    /// Optional replacement maximum path-byte ceiling.
    pub max_path_bytes: Option<u16>,
    /// Optional replacement call-bounds constructor parameters.
    pub call_bounds: Option<PlatformPathsCallBoundsConstructorParams>,
    /// Optional replacement `ST-02` store-root override map.
    pub store_root_overrides: Option<BTreeMap<StoreRootKind, String>>,
}

/// Builds a valid [`WindowsPlatformPathsSettingsConstructorParams`] using declared Windows operational defaults and empty overrides.
#[must_use]
pub fn build_windows_platform_paths_settings_constructor_params(
    overrides: WindowsPlatformPathsSettingsConstructorParamsOverrides,
) -> WindowsPlatformPathsSettingsConstructorParams {
    WindowsPlatformPathsSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION),
        max_path_bytes: overrides
            .max_path_bytes
            .unwrap_or(DEFAULT_WINDOWS_MAX_PATH_BYTES),
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS),
                    max_retry_attempts: Some(DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS),
                    retry_base_backoff_millis: Some(DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS),
                    retryable_transient_failures: Some(
                        PlatformPathsTransientFailureClass::ALL
                            .into_iter()
                            .collect::<BTreeSet<_>>(),
                    ),
                },
            )
        }),
        store_root_overrides: overrides.store_root_overrides.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_validated_windows_platform_paths_settings_no_overrides_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedWindowsPlatformPathsSettingsNoOverridesParamsOverrides {
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
    /// Optional replacement validated [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
}

/// Builds a valid [`ValidatedWindowsPlatformPathsSettingsNoOverridesParams`] using declared Windows defaults.
#[must_use]
pub fn build_validated_windows_platform_paths_settings_no_overrides_params(
    overrides: ValidatedWindowsPlatformPathsSettingsNoOverridesParamsOverrides,
) -> ValidatedWindowsPlatformPathsSettingsNoOverridesParams {
    ValidatedWindowsPlatformPathsSettingsNoOverridesParams {
        path_byte_limit: overrides.path_byte_limit.unwrap_or_else(|| {
            build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
                max_path_bytes: Some(DEFAULT_WINDOWS_MAX_PATH_BYTES),
            })
        }),
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_platform_paths_call_bounds(PlatformPathsCallBoundsConstructorParamsOverrides {
                deadline_millis: Some(DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS),
                max_retry_attempts: Some(DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS),
                retry_base_backoff_millis: Some(DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS),
                retryable_transient_failures: Some(
                    PlatformPathsTransientFailureClass::ALL
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                ),
            })
        }),
    }
}

/// Builds a validated [`WindowsPlatformPathsSettings`] via [`WindowsPlatformPathsSettings::try_new`].
#[must_use]
pub fn build_windows_platform_paths_settings(
    overrides: WindowsPlatformPathsSettingsConstructorParamsOverrides,
) -> WindowsPlatformPathsSettings {
    WindowsPlatformPathsSettings::try_new(build_windows_platform_paths_settings_constructor_params(
        overrides,
    ))
    .expect("built WindowsPlatformPathsSettingsConstructorParams satisfy settings invariants")
}

/// Builds a valid canonical Windows platform-paths settings [`serde_json::Value`] exercising all admitted fields and non-overlapping `ST-02` overrides.
#[must_use]
pub fn build_valid_windows_platform_paths_settings_json() -> Value {
    json!({
        "schema_version": WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        "max_path_bytes": DEFAULT_WINDOWS_MAX_PATH_BYTES,
        "call_bounds": {
            "deadline_millis": DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS,
            "max_retry_attempts": DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS,
            "retry_base_backoff_millis": DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS,
            "retryable_transient_failures": [
                PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy.name(),
                PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable.name(),
            ],
        },
        "store_root_overrides": {
            "config": r"C:\ChainTorrent\Config",
            "plaintext_cas": r"D:\ChainTorrent\PlaintextCas",
            "ciphertext_store": r"D:\ChainTorrent\CiphertextStore",
            "job_store": r"E:\ChainTorrent\JobStore",
            "logs_and_metrics": r"E:\ChainTorrent\LogsAndMetrics",
            "temporary": r"F:\ChainTorrent\Temporary",
        }
    })
}

/// Builds the fieldless [`AdmitWindowsPlatformPathsSettingsDeps`] slot.
#[must_use]
pub const fn build_admit_windows_platform_paths_settings_deps()
-> AdmitWindowsPlatformPathsSettingsDeps {
    AdmitWindowsPlatformPathsSettingsDeps {}
}

/// Builds the fieldless [`AdmitWindowsPlatformPathsSettingsParams`] slot.
#[must_use]
pub const fn build_admit_windows_platform_paths_settings_params()
-> AdmitWindowsPlatformPathsSettingsParams {
    AdmitWindowsPlatformPathsSettingsParams {}
}

/// Builds the fieldless [`AdmitWindowsPlatformPathsSettingsBytesDeps`] slot.
#[must_use]
pub const fn build_admit_windows_platform_paths_settings_bytes_deps()
-> AdmitWindowsPlatformPathsSettingsBytesDeps {
    AdmitWindowsPlatformPathsSettingsBytesDeps {}
}

/// Builds the fieldless [`AdmitWindowsPlatformPathsSettingsBytesParams`] slot.
#[must_use]
pub const fn build_admit_windows_platform_paths_settings_bytes_params()
-> AdmitWindowsPlatformPathsSettingsBytesParams {
    AdmitWindowsPlatformPathsSettingsBytesParams {}
}

/// Persisted malformed-input regression fixtures replayed by unit tests and fuzz targets (`XA-01`).
#[must_use]
pub fn windows_settings_regression_fixtures() -> Vec<Vec<u8>> {
    vec![
        vec![0xFF_u8, 0xFE_u8, 0xFD_u8],
        br#"{"schema_version": 1"#.to_vec(),
        br#"[]"#.to_vec(),
        br#"{}"#.to_vec(),
        br#"{"schema_version": 0}"#.to_vec(),
        br#"{"schema_version": 1, "unknown": true}"#.to_vec(),
        br#"{"schema_version": 1, "store_root_overrides": {"config": "C:\\"}}"#.to_vec(),
        br#"{"schema_version": 1, "store_root_overrides": {"config": "C:\\Data\\CON.txt"}}"#
            .to_vec(),
        br#"{"schema_version": 1, "store_root_overrides": {"config": "C:\\App\\Store", "temporary": "c:\\app\\store"}}"#
            .to_vec(),
        br#"{"schema_version": 1, "store_root_overrides": {"config": "C:\\App", "temporary": "c:\\app\\sub"}}"#
            .to_vec(),
    ]
}

fn serialize_json(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serde_json::Value serializes cleanly")
}

/// Shrinking `proptest` strategy producing malformed Windows platform-paths settings JSON byte payloads covering every refusal category (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
pub fn arb_malformed_windows_settings_json_bytes() -> impl Strategy<Value = Vec<u8>> {
    let oversized_bytes = (1_usize..=128_usize).prop_map(|extra| {
        let mut buf = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(extra)];
        if let Some(first) = buf.first_mut() {
            *first = b'{';
        }
        if let Some(last) = buf.last_mut() {
            *last = b'}';
        }
        buf
    });

    let invalid_utf8_or_syntax = prop_oneof![
        Just(vec![0x80_u8, 0xFF_u8, 0xFE_u8]),
        Just(br#"{"schema_version": 1"#.to_vec()),
        Just(br#"{schema_version: 1}"#.to_vec()),
        Just(b"".to_vec()),
    ];

    let structural_ceilings = prop_oneof![
        Just(serialize_json(&json!({"a": {"b": {"c": {"d": {"e": 1}}}}}))),
        Just({
            let mut map = Map::new();
            for idx in 0..=MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
                map.insert(format!("k{idx}"), Value::from(1_u64));
            }
            serialize_json(&Value::Object(map))
        }),
        Just({
            let mut root = Map::new();
            let mut count = 1_usize;
            for outer in 0..10_usize {
                let mut inner = Map::new();
                for k in 0..8_usize {
                    if count <= MAX_SETTINGS_JSON_NODES {
                        inner.insert(format!("n{k}"), Value::from(1_u64));
                        count = count.saturating_add(1);
                    }
                }
                root.insert(format!("g{outer}"), Value::Object(inner));
            }
            serialize_json(&Value::Object(root))
        }),
        Just({
            let huge = "a".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
            serialize_json(&json!({"schema_version": 1, "store_root_overrides": {"config": huge}}))
        }),
        Just({
            let items: Vec<Value> = (0..=MAX_SETTINGS_JSON_ARRAY_LEN)
                .map(|_| Value::from("os_environment_lookup_busy"))
                .collect();
            serialize_json(&json!({
                "schema_version": 1,
                "call_bounds": {"retryable_transient_failures": items}
            }))
        }),
    ];

    let schema_and_key_errors = prop_oneof![
        Just(serialize_json(&json!([1, 2, 3]))),
        Just(serialize_json(&json!("not_an_object"))),
        Just(serialize_json(&json!(null))),
        Just(serialize_json(&json!({}))),
        (2_u16..=65_535_u16).prop_map(|ver| serialize_json(&json!({"schema_version": ver}))),
        Just(serialize_json(&json!({"schema_version": 0}))),
        Just(serialize_json(&json!({"schema_version": "1"}))),
        Just(serialize_json(
            &json!({"schema_version": 1, "extra_key": 1})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "max_path_bytes": "260"})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": []})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "store_root_overrides": []})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"extra": 1}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"deadline_millis": -1}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 300}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": [1]}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": ["unknown_class"]}})
        )),
        Just(serialize_json(&json!({
            "schema_version": 1,
            "call_bounds": {
                "retryable_transient_failures": [
                    "os_environment_lookup_busy",
                    "os_environment_lookup_busy"
                ]
            }
        }))),
        Just(serialize_json(
            &json!({"schema_version": 1, "store_root_overrides": {"unknown_root": r"C:\ChainTorrent\X"}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "store_root_overrides": {"config": 123}})
        )),
    ];

    let bounds_and_paths = prop_oneof![
        Just(serialize_json(
            &json!({"schema_version": 1, "max_path_bytes": MIN_STORE_ROOT_PATH_BYTES.saturating_sub(1)})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "max_path_bytes": MAX_STORE_ROOT_PATH_BYTES.saturating_add(1)})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"deadline_millis": MIN_DISCOVERY_DEADLINE_MILLIS.saturating_sub(1)}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"deadline_millis": MAX_DISCOVERY_DEADLINE_MILLIS.saturating_add(1)}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": MAX_DISCOVERY_RETRY_ATTEMPTS.saturating_add(1)}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 0, "retry_base_backoff_millis": MIN_RETRY_BACKOFF_MILLIS}})
        )),
        Just(serialize_json(
            &json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 1, "retryable_transient_failures": []}})
        )),
        prop::sample::select(vec![
            "",
            "/var/lib/chaintorrent",
            r"relative\path",
            r"C:relative",
            r"C:/forward/slash",
            r"\\server\share\dir",
            r"\\?\C:\ChainTorrent\Config",
            r"\\.\pipe\chaintorrent",
            "C:\\ChainTorrent\\bad\0path",
            "C:\\ChainTorrent\\bad\npath",
            r"C:\",
            r"C:\ChainTorrent\Config\",
            r"C:\ChainTorrent/Config",
            r"C:\ChainTorrent\\Config",
            r"C:\ChainTorrent\.\Config",
            r"C:\ChainTorrent\..\Config",
            r"C:\ChainTorrent\Bad<Name",
            r"C:\ChainTorrent\Bad:Name",
            r"C:\ChainTorrent\TrailingDot.",
            r"C:\ChainTorrent\TrailingSpace ",
            r"C:\ChainTorrent\CON",
            r"C:\ChainTorrent\nul.log",
            r"C:\ChainTorrent\COM1",
            r"C:\ChainTorrent\lpt9.txt",
        ])
        .prop_map(|bad_path| {
            serialize_json(&json!({
                "schema_version": 1,
                "store_root_overrides": {"config": bad_path}
            }))
        }),
        Just(serialize_json(&json!({
            "schema_version": 1,
            "max_path_bytes": 16,
            "store_root_overrides": {"config": r"C:\ChainTorrent\TooLongPath"}
        }))),
        Just(serialize_json(&json!({
            "schema_version": 1,
            "store_root_overrides": {
                "config": r"C:\ChainTorrent\Same",
                "temporary": r"c:\chaintorrent\same"
            }
        }))),
        Just(serialize_json(&json!({
            "schema_version": 1,
            "store_root_overrides": {
                "config": r"C:\ChainTorrent\Root",
                "plaintext_cas": r"c:\chaintorrent\root\nested"
            }
        }))),
    ];

    prop_oneof![
        oversized_bytes,
        invalid_utf8_or_syntax,
        structural_ceilings,
        schema_and_key_errors,
        bounds_and_paths,
    ]
}
