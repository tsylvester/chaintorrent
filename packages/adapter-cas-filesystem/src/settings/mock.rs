//! Test-support builders, persisted regression fixtures, and shrinking `proptest` malformed-settings generators for [`super`].

use cas_port::declaration::{
    CasEvictionFormDescriptor, CasQuotaFormDescriptor, CasTarballByteLimit,
    CasTarballLimitPresetParams,
};
use proptest::collection::vec;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_CAS_CALL_DEADLINE_MILLIS, DEFAULT_CAS_EVICTION_FORM,
    DEFAULT_CAS_MAX_CONCURRENT_COMMITS, DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    DEFAULT_CAS_QUOTA_FORM, DEFAULT_CAS_STAGING_SUBDIR_NAME, DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1, FilesystemCasCallDeadline,
    FilesystemCasCallDeadlineParams, FilesystemCasConcurrencyLimit,
    FilesystemCasConcurrencyLimitParams, FilesystemCasDefaultsForRootParams,
    FilesystemCasJsonBytesAdmissionParams, FilesystemCasJsonValueAdmissionParams,
    FilesystemCasPinCardinalityLimit, FilesystemCasPinCardinalityLimitParams,
    FilesystemCasRootPath, FilesystemCasRootPathParams, FilesystemCasSettings,
    FilesystemCasSettingsParams, FilesystemCasStagingSubdir, FilesystemCasStagingSubdirParams,
    MAX_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_MAX_CONCURRENT_COMMITS,
    MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES,
    MIN_CAS_CALL_DEADLINE_MILLIS,
};

const DEFAULT_TEST_CAS_ROOT_PATH: &str = "/var/lib/chaintorrent/cas";

/// Reduced malformed configuration byte fixtures persisted for unit-test and fuzz-target regression replay.
pub const FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES: &[&[u8]] = &[
    b"",
    b"{not-json",
    b"\xff\xfe\xfd",
    b"[]",
    b"42",
    b"null",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"unknown_extra\":true}",
    b"{\"cas_root_path\":\"/var/cas\"}",
    b"{\"schema_version\":0,\"cas_root_path\":\"/var/cas\"}",
    b"{\"schema_version\":2,\"cas_root_path\":\"/var/cas\"}",
    b"{\"schema_version\":\"1\",\"cas_root_path\":\"/var/cas\"}",
    b"{\"schema_version\":1}",
    b"{\"schema_version\":1,\"cas_root_path\":\"relative/path\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/../etc/cas\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"staging_subdir_name\":\"a/b\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"staging_subdir_name\":\"..\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"symlink_policy\":\"symlinks_permitted\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"ciphertext_isolation\":\"shared_with_ciphertext_store\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"hit_access_boundary\":\"requires_remote_or_authorization\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"quota_mode\":\"unbounded_retention\",\"max_retained_bytes\":1024}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"quota_mode\":\"bounded_bytes\"}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"quota_mode\":\"bounded_bytes\",\"max_retained_bytes\":1024,\"max_tarball_bytes\":2048}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"call_deadline_millis\":99}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"max_concurrent_commits\":0}",
    b"{\"schema_version\":1,\"cas_root_path\":\"/var/cas\",\"max_pinned_projects_per_root\":0}",
    b"{\"a\":{\"b\":{\"c\":{\"d\":1}}}}",
];

/// Overrides for [`build_filesystem_cas_root_path_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasRootPathParamsOverrides {
    /// Optional replacement raw CAS root path.
    pub raw: Option<String>,
}

/// Builds a valid [`FilesystemCasRootPathParams`] instance.
pub fn build_filesystem_cas_root_path_params(
    overrides: FilesystemCasRootPathParamsOverrides,
) -> FilesystemCasRootPathParams {
    FilesystemCasRootPathParams {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_TEST_CAS_ROOT_PATH.to_owned()),
    }
}

/// Overrides for [`build_filesystem_cas_root_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasRootPathOverrides {
    /// Optional replacement validated CAS root path string.
    pub raw: Option<String>,
}

/// Builds a valid [`FilesystemCasRootPath`] instance.
pub fn build_filesystem_cas_root_path(
    overrides: FilesystemCasRootPathOverrides,
) -> FilesystemCasRootPath {
    FilesystemCasRootPath {
        raw: overrides
            .raw
            .unwrap_or_else(|| DEFAULT_TEST_CAS_ROOT_PATH.to_owned()),
    }
}

/// Overrides for [`build_filesystem_cas_staging_subdir_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasStagingSubdirParamsOverrides {
    /// Optional replacement staging subdirectory name.
    pub name: Option<String>,
}

/// Builds a valid [`FilesystemCasStagingSubdirParams`] instance.
pub fn build_filesystem_cas_staging_subdir_params(
    overrides: FilesystemCasStagingSubdirParamsOverrides,
) -> FilesystemCasStagingSubdirParams {
    FilesystemCasStagingSubdirParams {
        name: overrides
            .name
            .unwrap_or_else(|| DEFAULT_CAS_STAGING_SUBDIR_NAME.to_owned()),
    }
}

/// Overrides for [`build_filesystem_cas_staging_subdir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasStagingSubdirOverrides {
    /// Optional replacement validated staging subdirectory name.
    pub name: Option<String>,
}

/// Builds a valid [`FilesystemCasStagingSubdir`] instance.
pub fn build_filesystem_cas_staging_subdir(
    overrides: FilesystemCasStagingSubdirOverrides,
) -> FilesystemCasStagingSubdir {
    FilesystemCasStagingSubdir {
        name: overrides
            .name
            .unwrap_or_else(|| DEFAULT_CAS_STAGING_SUBDIR_NAME.to_owned()),
    }
}

/// Overrides for [`build_filesystem_cas_call_deadline_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasCallDeadlineParamsOverrides {
    /// Optional replacement deadline in milliseconds.
    pub millis: Option<u64>,
}

/// Builds a valid [`FilesystemCasCallDeadlineParams`] instance.
pub fn build_filesystem_cas_call_deadline_params(
    overrides: FilesystemCasCallDeadlineParamsOverrides,
) -> FilesystemCasCallDeadlineParams {
    FilesystemCasCallDeadlineParams {
        millis: overrides.millis.unwrap_or(DEFAULT_CAS_CALL_DEADLINE_MILLIS),
    }
}

/// Overrides for [`build_filesystem_cas_call_deadline`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasCallDeadlineOverrides {
    /// Optional replacement validated deadline in milliseconds.
    pub millis: Option<u64>,
}

/// Builds a valid [`FilesystemCasCallDeadline`] instance.
pub fn build_filesystem_cas_call_deadline(
    overrides: FilesystemCasCallDeadlineOverrides,
) -> FilesystemCasCallDeadline {
    FilesystemCasCallDeadline {
        millis: overrides.millis.unwrap_or(DEFAULT_CAS_CALL_DEADLINE_MILLIS),
    }
}

/// Overrides for [`build_filesystem_cas_concurrency_limit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasConcurrencyLimitParamsOverrides {
    /// Optional replacement concurrent commit ceiling.
    pub max_concurrent_commits: Option<u16>,
}

/// Builds a valid [`FilesystemCasConcurrencyLimitParams`] instance.
pub fn build_filesystem_cas_concurrency_limit_params(
    overrides: FilesystemCasConcurrencyLimitParamsOverrides,
) -> FilesystemCasConcurrencyLimitParams {
    FilesystemCasConcurrencyLimitParams {
        max_concurrent_commits: overrides
            .max_concurrent_commits
            .unwrap_or(DEFAULT_CAS_MAX_CONCURRENT_COMMITS),
    }
}

/// Overrides for [`build_filesystem_cas_concurrency_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasConcurrencyLimitOverrides {
    /// Optional replacement validated concurrent commit ceiling.
    pub max_concurrent_commits: Option<u16>,
}

/// Builds a valid [`FilesystemCasConcurrencyLimit`] instance.
pub fn build_filesystem_cas_concurrency_limit(
    overrides: FilesystemCasConcurrencyLimitOverrides,
) -> FilesystemCasConcurrencyLimit {
    FilesystemCasConcurrencyLimit {
        max_concurrent_commits: overrides
            .max_concurrent_commits
            .unwrap_or(DEFAULT_CAS_MAX_CONCURRENT_COMMITS),
    }
}

/// Overrides for [`build_filesystem_cas_pin_cardinality_limit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasPinCardinalityLimitParamsOverrides {
    /// Optional replacement per-root pin cardinality ceiling.
    pub max_pinned_projects_per_root: Option<u32>,
}

/// Builds a valid [`FilesystemCasPinCardinalityLimitParams`] instance.
pub fn build_filesystem_cas_pin_cardinality_limit_params(
    overrides: FilesystemCasPinCardinalityLimitParamsOverrides,
) -> FilesystemCasPinCardinalityLimitParams {
    FilesystemCasPinCardinalityLimitParams {
        max_pinned_projects_per_root: overrides
            .max_pinned_projects_per_root
            .unwrap_or(DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT),
    }
}

/// Overrides for [`build_filesystem_cas_pin_cardinality_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasPinCardinalityLimitOverrides {
    /// Optional replacement validated per-root pin cardinality ceiling.
    pub max_pinned_projects_per_root: Option<u32>,
}

/// Builds a valid [`FilesystemCasPinCardinalityLimit`] instance.
pub fn build_filesystem_cas_pin_cardinality_limit(
    overrides: FilesystemCasPinCardinalityLimitOverrides,
) -> FilesystemCasPinCardinalityLimit {
    FilesystemCasPinCardinalityLimit {
        max_pinned_projects_per_root: overrides
            .max_pinned_projects_per_root
            .unwrap_or(DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT),
    }
}

/// Overrides for [`build_filesystem_cas_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasSettingsParamsOverrides {
    /// Optional replacement CAS root path.
    pub cas_root_path: Option<FilesystemCasRootPath>,
    /// Optional replacement staging subdirectory.
    pub staging_subdir: Option<FilesystemCasStagingSubdir>,
    /// Optional replacement quota form.
    pub quota_form: Option<CasQuotaFormDescriptor>,
    /// Optional replacement eviction form.
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement per-tarball byte ceiling.
    pub max_tarball_byte_limit: Option<CasTarballByteLimit>,
    /// Optional replacement call deadline.
    pub call_deadline: Option<FilesystemCasCallDeadline>,
    /// Optional replacement concurrent commit ceiling.
    pub concurrency_limit: Option<FilesystemCasConcurrencyLimit>,
    /// Optional replacement pin cardinality ceiling.
    pub pin_cardinality_limit: Option<FilesystemCasPinCardinalityLimit>,
}

/// Builds a valid [`FilesystemCasSettingsParams`] instance.
pub fn build_filesystem_cas_settings_params(
    overrides: FilesystemCasSettingsParamsOverrides,
) -> FilesystemCasSettingsParams {
    FilesystemCasSettingsParams {
        cas_root_path: overrides
            .cas_root_path
            .unwrap_or_else(|| build_filesystem_cas_root_path(Default::default())),
        staging_subdir: overrides
            .staging_subdir
            .unwrap_or_else(|| build_filesystem_cas_staging_subdir(Default::default())),
        quota_form: overrides.quota_form.unwrap_or(DEFAULT_CAS_QUOTA_FORM),
        eviction_form: overrides.eviction_form.unwrap_or(DEFAULT_CAS_EVICTION_FORM),
        max_tarball_byte_limit: overrides.max_tarball_byte_limit.unwrap_or_else(|| {
            CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
                preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
            })
        }),
        call_deadline: overrides
            .call_deadline
            .unwrap_or_else(|| build_filesystem_cas_call_deadline(Default::default())),
        concurrency_limit: overrides
            .concurrency_limit
            .unwrap_or_else(|| build_filesystem_cas_concurrency_limit(Default::default())),
        pin_cardinality_limit: overrides
            .pin_cardinality_limit
            .unwrap_or_else(|| build_filesystem_cas_pin_cardinality_limit(Default::default())),
    }
}

/// Overrides for [`build_filesystem_cas_defaults_for_root_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasDefaultsForRootParamsOverrides {
    /// Optional replacement CAS root path.
    pub cas_root_path: Option<FilesystemCasRootPath>,
}

/// Builds a valid [`FilesystemCasDefaultsForRootParams`] instance.
pub fn build_filesystem_cas_defaults_for_root_params(
    overrides: FilesystemCasDefaultsForRootParamsOverrides,
) -> FilesystemCasDefaultsForRootParams {
    FilesystemCasDefaultsForRootParams {
        cas_root_path: overrides
            .cas_root_path
            .unwrap_or_else(|| build_filesystem_cas_root_path(Default::default())),
    }
}

/// Overrides for [`build_filesystem_cas_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasSettingsOverrides {
    /// Optional replacement CAS root path.
    pub cas_root_path: Option<FilesystemCasRootPath>,
    /// Optional replacement staging subdirectory.
    pub staging_subdir: Option<FilesystemCasStagingSubdir>,
    /// Optional replacement quota form.
    pub quota_form: Option<CasQuotaFormDescriptor>,
    /// Optional replacement eviction form.
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement per-tarball byte ceiling.
    pub max_tarball_byte_limit: Option<CasTarballByteLimit>,
    /// Optional replacement call deadline.
    pub call_deadline: Option<FilesystemCasCallDeadline>,
    /// Optional replacement concurrent commit ceiling.
    pub concurrency_limit: Option<FilesystemCasConcurrencyLimit>,
    /// Optional replacement pin cardinality ceiling.
    pub pin_cardinality_limit: Option<FilesystemCasPinCardinalityLimit>,
}

/// Builds a valid [`FilesystemCasSettings`] instance.
pub fn build_filesystem_cas_settings(
    overrides: FilesystemCasSettingsOverrides,
) -> FilesystemCasSettings {
    let params = build_filesystem_cas_settings_params(FilesystemCasSettingsParamsOverrides {
        cas_root_path: overrides.cas_root_path,
        staging_subdir: overrides.staging_subdir,
        quota_form: overrides.quota_form,
        eviction_form: overrides.eviction_form,
        max_tarball_byte_limit: overrides.max_tarball_byte_limit,
        call_deadline: overrides.call_deadline,
        concurrency_limit: overrides.concurrency_limit,
        pin_cardinality_limit: overrides.pin_cardinality_limit,
    });
    FilesystemCasSettings {
        cas_root_path: params.cas_root_path,
        staging_subdir: params.staging_subdir,
        quota_form: params.quota_form,
        eviction_form: params.eviction_form,
        max_tarball_byte_limit: params.max_tarball_byte_limit,
        call_deadline: params.call_deadline,
        concurrency_limit: params.concurrency_limit,
        pin_cardinality_limit: params.pin_cardinality_limit,
    }
}

/// Overrides for [`build_filesystem_cas_json_bytes_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasJsonBytesAdmissionParamsOverrides {}

/// Builds a [`FilesystemCasJsonBytesAdmissionParams`] borrowing `raw_json`.
pub fn build_filesystem_cas_json_bytes_admission_params(
    raw_json: &[u8],
    _overrides: FilesystemCasJsonBytesAdmissionParamsOverrides,
) -> FilesystemCasJsonBytesAdmissionParams<'_> {
    FilesystemCasJsonBytesAdmissionParams { raw_json }
}

/// Overrides for [`build_filesystem_cas_json_value_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasJsonValueAdmissionParamsOverrides {}

/// Builds a [`FilesystemCasJsonValueAdmissionParams`] borrowing `document`.
pub fn build_filesystem_cas_json_value_admission_params(
    document: &Value,
    _overrides: FilesystemCasJsonValueAdmissionParamsOverrides,
) -> FilesystemCasJsonValueAdmissionParams<'_> {
    FilesystemCasJsonValueAdmissionParams { document }
}

fn base_valid_settings_object() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "schema_version".to_owned(),
        json!(FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1),
    );
    map.insert(
        "cas_root_path".to_owned(),
        json!(DEFAULT_TEST_CAS_ROOT_PATH),
    );
    map
}

/// Shrinking `proptest` strategy producing malformed [`serde_json::Value`] settings documents guaranteed to fail admission.
pub fn malformed_filesystem_cas_settings_value_strategy() -> BoxedStrategy<Value> {
    prop_oneof![
        // Non-object roots
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            "[a-z0-9/_-]{0,32}".prop_map(Value::String),
            vec(any::<u8>(), 0..8).prop_map(|items| json!(items)),
        ],
        // Depth exceeding ceiling (> 4)
        Just(json!({"a": {"b": {"c": {"d": 1}}}})),
        // Unknown key
        "[a-z]{1,12}_unknown".prop_map(|key| {
            let mut map = base_valid_settings_object();
            map.insert(key, json!(true));
            Value::Object(map)
        }),
        // Unsupported schema version
        prop_oneof![Just(0_u64), (2_u64..1_000_u64),].prop_map(|version| {
            let mut map = base_valid_settings_object();
            map.insert("schema_version".to_owned(), json!(version));
            Value::Object(map)
        }),
        // Missing required fields
        prop_oneof![Just("schema_version"), Just("cas_root_path")].prop_map(|field| {
            let mut map = base_valid_settings_object();
            map.remove(field);
            Value::Object(map)
        }),
        // Invalid root path (empty, relative, or parent traversal)
        prop_oneof![
            Just(String::new()),
            "[a-z0-9_-]{1,16}/[a-z0-9_-]{1,16}".prop_map(|rel| rel),
            "[a-z0-9_-]{1,8}".prop_map(|seg| format!("/var/{seg}/../cas")),
        ]
        .prop_map(|bad_root| {
            let mut map = base_valid_settings_object();
            map.insert("cas_root_path".to_owned(), Value::String(bad_root));
            Value::Object(map)
        }),
        // Non-compliant policy overrides
        prop_oneof![
            Just(("symlink_policy", "symlinks_permitted")),
            Just(("ciphertext_isolation", "shared_with_ciphertext_store")),
            Just(("hit_access_boundary", "requires_remote_or_authorization")),
        ]
        .prop_map(|(field, value)| {
            let mut map = base_valid_settings_object();
            map.insert(field.to_owned(), json!(value));
            Value::Object(map)
        }),
        // Out-of-bounds operational limits
        prop_oneof![
            (0_u64..MIN_CAS_CALL_DEADLINE_MILLIS).prop_map(|ms| ("call_deadline_millis", ms)),
            (MAX_CAS_CALL_DEADLINE_MILLIS.saturating_add(1)
                ..MAX_CAS_CALL_DEADLINE_MILLIS.saturating_add(10_000))
                .prop_map(|ms| ("call_deadline_millis", ms)),
            Just(("max_concurrent_commits", 0_u64)),
            (u64::from(MAX_CAS_MAX_CONCURRENT_COMMITS).saturating_add(1)..1_000_u64)
                .prop_map(|n| ("max_concurrent_commits", n)),
            Just(("max_pinned_projects_per_root", 0_u64)),
            (u64::from(MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT).saturating_add(1)..100_000_u64)
                .prop_map(|n| ("max_pinned_projects_per_root", n)),
        ]
        .prop_map(|(field, value)| {
            let mut map = base_valid_settings_object();
            map.insert(field.to_owned(), json!(value));
            Value::Object(map)
        }),
        // Quota mismatches
        prop_oneof![
            Just(json!({
                "schema_version": FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
                "cas_root_path": DEFAULT_TEST_CAS_ROOT_PATH,
                "quota_mode": "unbounded_retention",
                "max_retained_bytes": 4096
            })),
            Just(json!({
                "schema_version": FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
                "cas_root_path": DEFAULT_TEST_CAS_ROOT_PATH,
                "quota_mode": "bounded_bytes"
            })),
            Just(json!({
                "schema_version": FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
                "cas_root_path": DEFAULT_TEST_CAS_ROOT_PATH,
                "quota_mode": "bounded_bytes",
                "max_retained_bytes": 1024,
                "max_tarball_bytes": 2048
            })),
        ],
    ]
    .boxed()
}

/// Shrinking `proptest` strategy producing malformed raw JSON byte buffers guaranteed to fail admission.
pub fn malformed_filesystem_cas_settings_json_bytes_strategy() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        malformed_filesystem_cas_settings_value_strategy()
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec())),
        // Invalid syntax / non-UTF-8
        prop_oneof![
            Just(Vec::new()),
            Just(b"{invalid".to_vec()),
            Just(vec![0xff_u8, 0xfe_u8, 0xfd_u8]),
            vec(0x80_u8..=0xff_u8, 1..32),
        ],
        // Oversized payload exceeding MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES
        (1_usize..=64_usize).prop_map(|extra| {
            let len = MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES.saturating_add(extra);
            vec![b' '; len]
        }),
    ]
    .boxed()
}
