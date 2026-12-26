//! Reusable `test-support` builders, production-typed function mock, and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use storage_port::declaration::StorageRootIdentifier;

use super::interface::{
    AdmitRedbStorageSettingsDeps, AdmitRedbStorageSettingsParams, AdmitRedbStorageSettingsReturn,
    AdmitRedbStorageSettingsSuccessReturn, DEFAULT_REDB_CACHE_SIZE_BYTES,
    DEFAULT_REDB_CALL_DEADLINE_MILLIS, MAX_DATABASE_PATH_BYTES, MAX_REDB_CACHE_SIZE_BYTES,
    MAX_REDB_CALL_DEADLINE_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MIN_REDB_CACHE_SIZE_BYTES,
    MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettingKey, RedbStorageSettings,
};

pub(super) const DEFAULT_DATABASE_PATH: &str = "var/lib/chaintorrent/storage.redb";

pub(super) fn default_scoped_store_roots() -> BTreeSet<StorageRootIdentifier> {
    BTreeSet::from([
        StorageRootIdentifier::JobStore,
        StorageRootIdentifier::Configuration,
    ])
}

/// Optional field overrides for [`build_admit_redb_storage_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitRedbStorageSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_redb_storage_settings_deps(
    overrides: AdmitRedbStorageSettingsDepsOverrides,
) -> AdmitRedbStorageSettingsDeps {
    let AdmitRedbStorageSettingsDepsOverrides {} = overrides;
    AdmitRedbStorageSettingsDeps {}
}

/// Optional field overrides for [`build_admit_redb_storage_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitRedbStorageSettingsParams`] instance.
#[must_use]
pub const fn build_admit_redb_storage_settings_params(
    overrides: AdmitRedbStorageSettingsParamsOverrides,
) -> AdmitRedbStorageSettingsParams {
    let AdmitRedbStorageSettingsParamsOverrides {} = overrides;
    AdmitRedbStorageSettingsParams {}
}

/// Optional field overrides for [`build_redb_storage_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbStorageSettingsOverrides {
    /// Optional replacement holder-scoped [`StorageRootIdentifier`] set.
    pub scoped_store_roots: Option<BTreeSet<StorageRootIdentifier>>,
    /// Optional replacement repointable database path string.
    pub database_path: Option<String>,
    /// Optional replacement page-cache size in bytes.
    pub cache_size_bytes: Option<u64>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a validated [`RedbStorageSettings`] instance through [`super::admit_redb_storage_settings`].
#[must_use]
pub fn build_redb_storage_settings(overrides: RedbStorageSettingsOverrides) -> RedbStorageSettings {
    let scoped_store_roots = overrides
        .scoped_store_roots
        .unwrap_or_else(default_scoped_store_roots);
    let database_path = overrides
        .database_path
        .unwrap_or_else(|| DEFAULT_DATABASE_PATH.to_owned());
    let cache_size_bytes = overrides
        .cache_size_bytes
        .unwrap_or(DEFAULT_REDB_CACHE_SIZE_BYTES);
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(DEFAULT_REDB_CALL_DEADLINE_MILLIS);

    let payload = build_settings_json(
        &scoped_store_roots,
        &database_path,
        Some(cache_size_bytes),
        Some(call_deadline_millis),
    );
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    super::admit_redb_storage_settings(&deps, params, payload)
        .expect("built RedbStorageSettingsOverrides satisfy all settings invariants")
        .settings
}

/// Optional field overrides for [`build_admit_redb_storage_settings_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsSuccessReturnOverrides {
    /// Optional replacement [`RedbStorageSettings`].
    pub settings: Option<RedbStorageSettings>,
}

/// Builds a valid [`AdmitRedbStorageSettingsSuccessReturn`] instance.
#[must_use]
pub fn build_admit_redb_storage_settings_success_return(
    overrides: AdmitRedbStorageSettingsSuccessReturnOverrides,
) -> AdmitRedbStorageSettingsSuccessReturn {
    AdmitRedbStorageSettingsSuccessReturn {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_redb_storage_settings(Default::default())),
    }
}

/// Production-typed function mock implementing [`super::AdmitRedbStorageSettingsFn`] and returning built default settings.
pub fn mock_admit_redb_storage_settings(
    _deps: &AdmitRedbStorageSettingsDeps,
    _params: AdmitRedbStorageSettingsParams,
    _payload: serde_json::Value,
) -> AdmitRedbStorageSettingsReturn {
    Ok(build_admit_redb_storage_settings_success_return(
        Default::default(),
    ))
}

pub(super) fn build_settings_json(
    scoped_store_roots: &BTreeSet<StorageRootIdentifier>,
    database_path: &str,
    cache_size_bytes: Option<u64>,
    call_deadline_millis: Option<u64>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        RedbStorageSettingKey::ScopedStoreRoots.name().to_owned(),
        serde_json::Value::Array(
            scoped_store_roots
                .iter()
                .map(|root| serde_json::Value::String(root.name().to_owned()))
                .collect(),
        ),
    );
    map.insert(
        RedbStorageSettingKey::DatabasePath.name().to_owned(),
        serde_json::Value::String(database_path.to_owned()),
    );
    if let Some(cache) = cache_size_bytes {
        map.insert(
            RedbStorageSettingKey::CacheSizeBytes.name().to_owned(),
            serde_json::Value::Number(cache.into()),
        );
    }
    if let Some(deadline) = call_deadline_millis {
        map.insert(
            RedbStorageSettingKey::CallDeadlineMillis.name().to_owned(),
            serde_json::Value::Number(deadline.into()),
        );
    }
    serde_json::Value::Object(map)
}

/// Persisted valid or malformed settings regression fixture replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbStorageSettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub label: &'static str,
    /// `true` when `payload` must be admitted; `false` when `payload` must be refused.
    pub expected_valid: bool,
    /// Untrusted JSON document replayed through [`super::admit_redb_storage_settings`].
    pub payload: serde_json::Value,
}

/// Returns persisted valid and malformed [`RedbStorageSettingsRegressionCase`] fixtures replayed ahead of seeded generator runs.
#[must_use]
pub fn persisted_redb_storage_settings_regression_cases() -> Vec<RedbStorageSettingsRegressionCase>
{
    let all_roots: BTreeSet<StorageRootIdentifier> =
        StorageRootIdentifier::ALL.into_iter().collect();
    let single_root = BTreeSet::from([StorageRootIdentifier::JobStore]);
    let oversized_doc_value = "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES);
    let oversized_path = "p".repeat(MAX_DATABASE_PATH_BYTES.saturating_add(1));

    vec![
        RedbStorageSettingsRegressionCase {
            label: "valid-required-only-defaults",
            expected_valid: true,
            payload: build_settings_json(&single_root, DEFAULT_DATABASE_PATH, None, None),
        },
        RedbStorageSettingsRegressionCase {
            label: "valid-explicit-min-extrema",
            expected_valid: true,
            payload: build_settings_json(
                &single_root,
                "store.redb",
                Some(MIN_REDB_CACHE_SIZE_BYTES),
                Some(MIN_REDB_CALL_DEADLINE_MILLIS),
            ),
        },
        RedbStorageSettingsRegressionCase {
            label: "valid-explicit-max-extrema-all-roots",
            expected_valid: true,
            payload: build_settings_json(
                &all_roots,
                "data/v1..v2/storage.redb",
                Some(MAX_REDB_CACHE_SIZE_BYTES),
                Some(MAX_REDB_CALL_DEADLINE_MILLIS),
            ),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-document-exceeds-max-bytes",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": oversized_doc_value,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-non-object-null",
            expected_valid: false,
            payload: serde_json::Value::Null,
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-unknown-setting-key",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
                "journal_mode": "wal",
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-missing-scoped-store-roots",
            expected_valid: false,
            payload: serde_json::json!({
                "database_path": DEFAULT_DATABASE_PATH,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-missing-database-path",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-empty-scoped-store-roots",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": [],
                "database_path": DEFAULT_DATABASE_PATH,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-scoped-store-roots-exceed-max",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": [
                    "configuration",
                    "plaintext_cas",
                    "owned_ciphertext",
                    "job_store",
                    "logs_and_metrics",
                    "temporary",
                    "job_store"
                ],
                "database_path": DEFAULT_DATABASE_PATH,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-unrecognized-scoped-store-root",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["unrecognized_root"],
                "database_path": DEFAULT_DATABASE_PATH,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-duplicate-scoped-store-root",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store", "job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-database-path-empty",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "",
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-database-path-exceeds-max-bytes",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": oversized_path,
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-database-path-contains-nul",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/\0storage.redb",
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-database-path-parent-traversal",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/../storage.redb",
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-database-path-trailing-separator",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": "var/lib/chaintorrent/",
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-cache-size-below-min",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
                "cache_size_bytes": MIN_REDB_CACHE_SIZE_BYTES.saturating_sub(1),
            }),
        },
        RedbStorageSettingsRegressionCase {
            label: "malformed-call-deadline-above-max",
            expected_valid: false,
            payload: serde_json::json!({
                "scoped_store_roots": ["job_store"],
                "database_path": DEFAULT_DATABASE_PATH,
                "call_deadline_millis": MAX_REDB_CALL_DEADLINE_MILLIS.saturating_add(1),
            }),
        },
    ]
}
