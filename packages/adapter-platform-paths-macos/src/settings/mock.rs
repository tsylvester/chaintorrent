//! Reusable `test-support` builders (`*Overrides` and `build_*`), shrinking `proptest` malformed-settings generator, and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsTransientFailureClass, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams,
};
use proptest::prelude::{BoxedStrategy, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitMacosPlatformPathsSettingsBytesDeps, AdmitMacosPlatformPathsSettingsBytesParams,
    AdmitMacosPlatformPathsSettingsDeps, AdmitMacosPlatformPathsSettingsParams,
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    DEFAULT_MACOS_MAX_RETRY_ATTEMPTS, DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
    MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MAX_SETTINGS_JSON_ARRAY_LEN,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_STRING_BYTES,
    MacosPlatformPathsSettings, MacosPlatformPathsSettingsConstructorParams,
    MacosStoreRootOverridePath, MacosStoreRootOverridePathConstructorParams,
    ValidatedMacosPlatformPathsSettingsNoOverridesParams,
};

const DEFAULT_OVERRIDE_PATH: &str = "/Users/holder/Library/Application Support/ChainTorrent/config";

/// Persisted malformed-settings regression fixtures replayed by unit tests and the coverage-guided fuzz target (`XA-01`).
pub const MACOS_SETTINGS_REGRESSION_FIXTURES: &[&[u8]] = &[
    b"",
    b"{",
    &[0xFF_u8, 0xFE_u8, 0x00_u8],
    b"null",
    b"[]",
    b"{}",
    b"{\"schema_version\":0}",
    b"{\"schema_version\":2}",
    b"{\"schema_version\":1,\"unexpected\":true}",
    b"{\"schema_version\":1,\"max_path_bytes\":15}",
    b"{\"schema_version\":1,\"call_bounds\":{\"deadline_millis\":10}}",
    b"{\"schema_version\":1,\"call_bounds\":{\"max_retry_attempts\":0,\"retry_base_backoff_millis\":50}}",
    b"{\"schema_version\":1,\"call_bounds\":{\"retryable_transient_failures\":[\"os_environment_lookup_busy\",\"os_environment_lookup_busy\"]}}",
    b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/\"}}",
    b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/ct/a\",\"temporary\":\"/tmp/ct/a\"}}",
    b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/ct\",\"temporary\":\"/tmp/ct/tmp\"}}",
];

/// Optional field overrides for [`build_macos_store_root_override_path_constructor_params`] and [`build_macos_store_root_override_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosStoreRootOverridePathConstructorParamsOverrides {
    /// Optional replacement `ST-02` store-root kind.
    pub store_root: Option<StoreRootKind>,
    /// Optional replacement raw POSIX override path string.
    pub raw_path: Option<String>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
}

/// Builds a valid [`MacosStoreRootOverridePathConstructorParams`] defaulting to `Config`, a canonical macOS Application Support path, and `DEFAULT_MACOS_MAX_PATH_BYTES`.
#[must_use]
pub fn build_macos_store_root_override_path_constructor_params(
    overrides: MacosStoreRootOverridePathConstructorParamsOverrides,
) -> MacosStoreRootOverridePathConstructorParams {
    let default_limit = StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
        max_path_bytes: DEFAULT_MACOS_MAX_PATH_BYTES,
    })
    .expect("DEFAULT_MACOS_MAX_PATH_BYTES satisfies StoreRootPathByteLimit bounds");
    MacosStoreRootOverridePathConstructorParams {
        store_root: overrides.store_root.unwrap_or(StoreRootKind::Config),
        raw_path: overrides
            .raw_path
            .unwrap_or_else(|| DEFAULT_OVERRIDE_PATH.to_owned()),
        path_byte_limit: overrides.path_byte_limit.unwrap_or(default_limit),
    }
}

/// Builds a validated [`MacosStoreRootOverridePath`] via [`MacosStoreRootOverridePath::try_new`].
#[must_use]
pub fn build_macos_store_root_override_path(
    overrides: MacosStoreRootOverridePathConstructorParamsOverrides,
) -> MacosStoreRootOverridePath {
    MacosStoreRootOverridePath::try_new(build_macos_store_root_override_path_constructor_params(
        overrides,
    ))
    .expect("built MacosStoreRootOverridePathConstructorParams satisfy macOS POSIX path invariants")
}

/// Optional field overrides for [`build_macos_platform_paths_settings_constructor_params`] and [`build_macos_platform_paths_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosPlatformPathsSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<u16>,
    /// Optional replacement maximum path byte ceiling.
    pub max_path_bytes: Option<u16>,
    /// Optional replacement adapter call-bounds constructor parameters.
    pub call_bounds: Option<PlatformPathsCallBoundsConstructorParams>,
    /// Optional replacement raw POSIX store-root overrides map.
    pub store_root_overrides: Option<BTreeMap<StoreRootKind, String>>,
}

/// Builds a valid [`MacosPlatformPathsSettingsConstructorParams`] carrying declared macOS operational defaults and empty overrides.
#[must_use]
pub fn build_macos_platform_paths_settings_constructor_params(
    overrides: MacosPlatformPathsSettingsConstructorParamsOverrides,
) -> MacosPlatformPathsSettingsConstructorParams {
    let default_call_bounds = PlatformPathsCallBoundsConstructorParams {
        deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
        max_retry_attempts: DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
        retry_base_backoff_millis: DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
        retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
            .into_iter()
            .collect::<BTreeSet<_>>(),
    };
    MacosPlatformPathsSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION),
        max_path_bytes: overrides
            .max_path_bytes
            .unwrap_or(DEFAULT_MACOS_MAX_PATH_BYTES),
        call_bounds: overrides.call_bounds.unwrap_or(default_call_bounds),
        store_root_overrides: overrides.store_root_overrides.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_validated_macos_platform_paths_settings_no_overrides_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedMacosPlatformPathsSettingsNoOverridesParamsOverrides {
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
    /// Optional replacement validated [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
}

/// Builds a valid [`ValidatedMacosPlatformPathsSettingsNoOverridesParams`] carrying declared macOS operational defaults.
#[must_use]
pub fn build_validated_macos_platform_paths_settings_no_overrides_params(
    overrides: ValidatedMacosPlatformPathsSettingsNoOverridesParamsOverrides,
) -> ValidatedMacosPlatformPathsSettingsNoOverridesParams {
    let default_limit = StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
        max_path_bytes: DEFAULT_MACOS_MAX_PATH_BYTES,
    })
    .expect("DEFAULT_MACOS_MAX_PATH_BYTES satisfies StoreRootPathByteLimit bounds");
    let default_bounds =
        PlatformPathsCallBounds::try_new(PlatformPathsCallBoundsConstructorParams {
            deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
            retry_base_backoff_millis: DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
            retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
                .into_iter()
                .collect::<BTreeSet<_>>(),
        })
        .expect("declared macOS operational defaults satisfy PlatformPathsCallBounds bounds");
    ValidatedMacosPlatformPathsSettingsNoOverridesParams {
        path_byte_limit: overrides.path_byte_limit.unwrap_or(default_limit),
        call_bounds: overrides.call_bounds.unwrap_or(default_bounds),
    }
}

/// Builds a validated [`MacosPlatformPathsSettings`] via [`MacosPlatformPathsSettings::try_new`].
#[must_use]
pub fn build_macos_platform_paths_settings(
    overrides: MacosPlatformPathsSettingsConstructorParamsOverrides,
) -> MacosPlatformPathsSettings {
    MacosPlatformPathsSettings::try_new(build_macos_platform_paths_settings_constructor_params(
        overrides,
    ))
    .expect("built MacosPlatformPathsSettingsConstructorParams satisfy macOS settings invariants")
}

/// Builds a valid [`serde_json::Value`] configuration document carrying `schema_version: 1` and declared macOS defaults.
#[must_use]
pub fn build_valid_macos_platform_paths_settings_json() -> Value {
    json!({
        "schema_version": MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        "max_path_bytes": DEFAULT_MACOS_MAX_PATH_BYTES,
        "call_bounds": {
            "deadline_millis": DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
            "max_retry_attempts": DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
            "retry_base_backoff_millis": DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
            "retryable_transient_failures": [
                PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy.name(),
                PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable.name(),
            ],
        },
        "store_root_overrides": {},
    })
}

/// Builds empty collaborator dependencies for [`super::admit_macos_platform_paths_settings`].
#[must_use]
pub const fn build_admit_macos_platform_paths_settings_deps() -> AdmitMacosPlatformPathsSettingsDeps
{
    AdmitMacosPlatformPathsSettingsDeps {}
}

/// Builds fieldless trusted parameters for [`super::admit_macos_platform_paths_settings`].
#[must_use]
pub const fn build_admit_macos_platform_paths_settings_params()
-> AdmitMacosPlatformPathsSettingsParams {
    AdmitMacosPlatformPathsSettingsParams {}
}

/// Builds empty collaborator dependencies for [`super::admit_macos_platform_paths_settings_bytes`].
#[must_use]
pub const fn build_admit_macos_platform_paths_settings_bytes_deps()
-> AdmitMacosPlatformPathsSettingsBytesDeps {
    AdmitMacosPlatformPathsSettingsBytesDeps {}
}

/// Builds fieldless trusted parameters for [`super::admit_macos_platform_paths_settings_bytes`].
#[must_use]
pub const fn build_admit_macos_platform_paths_settings_bytes_params()
-> AdmitMacosPlatformPathsSettingsBytesParams {
    AdmitMacosPlatformPathsSettingsBytesParams {}
}

fn serialize_json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serde_json::Value serializes to UTF-8 JSON bytes")
}

/// Shrinking `proptest` generator producing malformed macOS platform-paths settings byte payloads covering oversized documents, invalid UTF-8/JSON, structural ceiling violations, schema/key/type errors, out-of-bounds domain values, invalid POSIX override paths, and coinciding/overlapping store roots (`XA-01`).
pub fn arb_malformed_macos_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let oversized_bytes = (1_usize..=64_usize)
        .prop_map(|extra| vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(extra)]);

    let invalid_utf8_or_syntax = prop_oneof![
        proptest::strategy::Just(vec![0xFF_u8, 0xFE_u8, 0x80_u8]),
        proptest::strategy::Just(b"{".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,}".to_vec()),
        proptest::strategy::Just(b"".to_vec()),
    ];

    let structural_ceiling_violations = prop_oneof![
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "a": { "b": { "c": { "d": 1 } } }
        }))),
        proptest::strategy::Just({
            let mut map = Map::new();
            for index in 0..=MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
                map.insert(format!("k{index}"), Value::from(1_u64));
            }
            serialize_json_bytes(&Value::Object(map))
        }),
        proptest::strategy::Just({
            let mut map = Map::new();
            for index in 0..10_usize {
                map.insert(
                    format!("g{index}"),
                    Value::Array(vec![Value::from(1_u64); MAX_SETTINGS_JSON_ARRAY_LEN]),
                );
            }
            serialize_json_bytes(&Value::Object(map))
        }),
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "store_root_overrides": {
                "config": format!("/{}", "a".repeat(MAX_SETTINGS_JSON_STRING_BYTES))
            }
        }))),
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "call_bounds": {
                "retryable_transient_failures": vec!["os_environment_lookup_busy"; MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1)]
            }
        }))),
    ];

    let non_object_or_schema_errors = prop_oneof![
        proptest::strategy::Just(b"null".to_vec()),
        proptest::strategy::Just(b"true".to_vec()),
        proptest::strategy::Just(b"42".to_vec()),
        proptest::strategy::Just(b"\"macos\"".to_vec()),
        proptest::strategy::Just(b"[1,2,3]".to_vec()),
        proptest::strategy::Just(b"{}".to_vec()),
        (2_u16..=u16::MAX)
            .prop_map(|version| { serialize_json_bytes(&json!({ "schema_version": version })) }),
        proptest::strategy::Just(b"{\"schema_version\":0}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":\"1\"}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"unknown_key\":true}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"max_path_bytes\":\"1024\"}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":[]}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":[]}".to_vec()),
    ];

    let call_bounds_and_limit_errors = prop_oneof![
        (0_u16..16_u16).prop_map(|limit| {
            serialize_json_bytes(&json!({ "schema_version": 1, "max_path_bytes": limit }))
        }),
        (4_097_u16..=8_192_u16).prop_map(|limit| {
            serialize_json_bytes(&json!({ "schema_version": 1, "max_path_bytes": limit }))
        }),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"bad_key\":1}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"deadline_millis\":-1}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"max_retry_attempts\":256}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"retry_base_backoff_millis\":\"50\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"retryable_transient_failures\":[123]}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"retryable_transient_failures\":[\"not_a_class\"]}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"retryable_transient_failures\":[\"os_environment_lookup_busy\",\"os_environment_lookup_busy\"]}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"deadline_millis\":10}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"max_retry_attempts\":9}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"max_retry_attempts\":0,\"retry_base_backoff_millis\":50}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"call_bounds\":{\"max_retry_attempts\":1,\"retryable_transient_failures\":[]}}".to_vec()),
    ];

    let override_path_and_relation_errors = prop_oneof![
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"not_a_root\":\"/tmp/a\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":123}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"relative/path\"}}".to_vec()),
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "store_root_overrides": { "config": "/tmp/a\0b" }
        }))),
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "store_root_overrides": { "config": "/tmp/a\nb" }
        }))),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/ct/\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp//ct\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/./ct\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/../ct\"}}".to_vec()),
        proptest::strategy::Just(serialize_json_bytes(&json!({
            "schema_version": 1,
            "max_path_bytes": 16,
            "store_root_overrides": { "config": "/Users/holder/too_long_override_path" }
        }))),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/ct/shared\",\"temporary\":\"/tmp/ct/shared\"}}".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":1,\"store_root_overrides\":{\"config\":\"/tmp/ct\",\"temporary\":\"/tmp/ct/nested\"}}".to_vec()),
    ];

    prop_oneof![
        oversized_bytes,
        invalid_utf8_or_syntax,
        structural_ceiling_violations,
        non_object_or_schema_errors,
        call_bounds_and_limit_errors,
        override_path_and_relation_errors,
    ]
    .boxed()
}
