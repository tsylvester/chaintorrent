//! Owned-object builders and persisted regression fixtures for [`super`].

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_unit_name,
};
use serde_json::{Map, Value, json};

use super::admit_scheduled_task_settings;
use super::interface::{
    DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_RETRY_BACKOFF_MILLIS, DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX,
    DEFAULT_SCHEDULED_TASK_NAME, DEFAULT_SUPERVISOR_DEADLINE_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_OBJECT_KEYS,
    ScheduledTaskFolderPrefix, ScheduledTaskFolderPrefixConstructorParams,
    ScheduledTaskLifecycleSettings, ScheduledTaskLockRoot, ScheduledTaskLockRootConstructorParams,
    ScheduledTaskSettingsAdmissionDeps, ScheduledTaskSettingsAdmissionParams,
    ScheduledTaskSettingsDomain, ScheduledTaskSettingsError, ScheduledTaskSettingsField,
    ScheduledTaskSettingsSchemaVersion,
};

/// Default valid local Windows lock root used by test-support builders.
pub const TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT: &str = "C:\\Users\\holder\\ChainTorrent\\locks";

/// Fieldless overrides for [`build_scheduled_task_settings_admission_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskSettingsAdmissionDepsOverrides {}

/// Builds a valid [`ScheduledTaskSettingsAdmissionDeps`].
pub fn build_scheduled_task_settings_admission_deps(
    _overrides: ScheduledTaskSettingsAdmissionDepsOverrides,
) -> ScheduledTaskSettingsAdmissionDeps {
    ScheduledTaskSettingsAdmissionDeps {}
}

/// Fieldless overrides for [`build_scheduled_task_settings_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskSettingsAdmissionParamsOverrides {}

/// Builds a valid [`ScheduledTaskSettingsAdmissionParams`].
pub fn build_scheduled_task_settings_admission_params(
    _overrides: ScheduledTaskSettingsAdmissionParamsOverrides,
) -> ScheduledTaskSettingsAdmissionParams {
    ScheduledTaskSettingsAdmissionParams {}
}

/// Overrides for [`build_scheduled_task_folder_prefix_constructor_params`] and [`build_scheduled_task_folder_prefix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskFolderPrefixConstructorParamsOverrides {
    /// Optional replacement folder prefix string.
    pub prefix: Option<String>,
}

/// Builds valid [`ScheduledTaskFolderPrefixConstructorParams`].
pub fn build_scheduled_task_folder_prefix_constructor_params(
    overrides: ScheduledTaskFolderPrefixConstructorParamsOverrides,
) -> ScheduledTaskFolderPrefixConstructorParams {
    ScheduledTaskFolderPrefixConstructorParams {
        prefix: overrides
            .prefix
            .unwrap_or_else(|| DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX.to_owned()),
    }
}

/// Builds a validated [`ScheduledTaskFolderPrefix`].
pub fn build_scheduled_task_folder_prefix(
    overrides: ScheduledTaskFolderPrefixConstructorParamsOverrides,
) -> ScheduledTaskFolderPrefix {
    let params = build_scheduled_task_folder_prefix_constructor_params(overrides);
    match ScheduledTaskFolderPrefix::try_new(params) {
        Ok(valid) => valid,
        Err(_) => ScheduledTaskFolderPrefix {
            prefix: DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX.to_owned(),
        },
    }
}

/// Overrides for [`build_scheduled_task_lock_root_constructor_params`] and [`build_scheduled_task_lock_root`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskLockRootConstructorParamsOverrides {
    /// Optional replacement Windows lock root path string.
    pub root: Option<String>,
}

/// Builds valid [`ScheduledTaskLockRootConstructorParams`].
pub fn build_scheduled_task_lock_root_constructor_params(
    overrides: ScheduledTaskLockRootConstructorParamsOverrides,
) -> ScheduledTaskLockRootConstructorParams {
    ScheduledTaskLockRootConstructorParams {
        root: overrides
            .root
            .unwrap_or_else(|| TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT.to_owned()),
    }
}

/// Builds a validated [`ScheduledTaskLockRoot`].
pub fn build_scheduled_task_lock_root(
    overrides: ScheduledTaskLockRootConstructorParamsOverrides,
) -> ScheduledTaskLockRoot {
    let params = build_scheduled_task_lock_root_constructor_params(overrides);
    match ScheduledTaskLockRoot::try_new(params) {
        Ok(valid) => valid,
        Err(_) => ScheduledTaskLockRoot {
            root: TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT.to_owned(),
        },
    }
}

/// Overrides for [`build_valid_scheduled_task_settings_document`] and [`build_scheduled_task_lifecycle_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskSettingsDocumentOverrides {
    /// Optional replacement `"schema_version"` string.
    pub schema_version: Option<String>,
    /// Optional explicit `"task_name"` string (`None` omits optional key).
    pub task_name: Option<String>,
    /// Optional explicit `"task_folder_prefix"` string (`None` omits optional key).
    pub task_folder_prefix: Option<String>,
    /// Optional replacement `"lock_root"` string.
    pub lock_root: Option<String>,
    /// Optional explicit `"supervisor_deadline_millis"` (`None` omits optional key).
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional explicit `"max_retry_attempts"` (`None` omits optional key).
    pub max_retry_attempts: Option<u32>,
    /// Optional explicit `"initial_retry_backoff_millis"` (`None` omits optional key).
    pub initial_retry_backoff_millis: Option<u64>,
    /// Optional explicit `"max_retry_backoff_millis"` (`None` omits optional key).
    pub max_retry_backoff_millis: Option<u64>,
}

/// Builds a valid JSON configuration document for [`admit_scheduled_task_settings`].
pub fn build_valid_scheduled_task_settings_document(
    overrides: ScheduledTaskSettingsDocumentOverrides,
) -> Value {
    let mut map = Map::new();
    let schema_version = overrides
        .schema_version
        .unwrap_or_else(|| ScheduledTaskSettingsSchemaVersion::V1.name().to_owned());
    let lock_root = overrides
        .lock_root
        .unwrap_or_else(|| TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT.to_owned());

    map.insert(
        ScheduledTaskSettingsField::SchemaVersion.name().to_owned(),
        Value::String(schema_version),
    );
    map.insert(
        ScheduledTaskSettingsField::LockRoot.name().to_owned(),
        Value::String(lock_root),
    );

    if let Some(task_name) = overrides.task_name {
        map.insert(
            ScheduledTaskSettingsField::TaskName.name().to_owned(),
            Value::String(task_name),
        );
    }
    if let Some(task_folder_prefix) = overrides.task_folder_prefix {
        map.insert(
            ScheduledTaskSettingsField::TaskFolderPrefix
                .name()
                .to_owned(),
            Value::String(task_folder_prefix),
        );
    }
    if let Some(supervisor_deadline_millis) = overrides.supervisor_deadline_millis {
        map.insert(
            ScheduledTaskSettingsField::SupervisorDeadlineMillis
                .name()
                .to_owned(),
            json!(supervisor_deadline_millis),
        );
    }
    if let Some(max_retry_attempts) = overrides.max_retry_attempts {
        map.insert(
            ScheduledTaskSettingsField::MaxRetryAttempts
                .name()
                .to_owned(),
            json!(max_retry_attempts),
        );
    }
    if let Some(initial_retry_backoff_millis) = overrides.initial_retry_backoff_millis {
        map.insert(
            ScheduledTaskSettingsField::InitialRetryBackoffMillis
                .name()
                .to_owned(),
            json!(initial_retry_backoff_millis),
        );
    }
    if let Some(max_retry_backoff_millis) = overrides.max_retry_backoff_millis {
        map.insert(
            ScheduledTaskSettingsField::MaxRetryBackoffMillis
                .name()
                .to_owned(),
            json!(max_retry_backoff_millis),
        );
    }

    Value::Object(map)
}

/// Builds a validated [`ScheduledTaskLifecycleSettings`] through [`admit_scheduled_task_settings`].
pub fn build_scheduled_task_lifecycle_settings(
    overrides: ScheduledTaskSettingsDocumentOverrides,
) -> ScheduledTaskLifecycleSettings {
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let document = build_valid_scheduled_task_settings_document(overrides);
    match admit_scheduled_task_settings(&deps, params, document) {
        Ok(settings) => settings,
        Err(_) => ScheduledTaskLifecycleSettings {
            schema_version: ScheduledTaskSettingsSchemaVersion::V1,
            task_name: build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
                name: Some(DEFAULT_SCHEDULED_TASK_NAME.to_owned()),
            }),
            task_folder_prefix: build_scheduled_task_folder_prefix(
                ScheduledTaskFolderPrefixConstructorParamsOverrides::default(),
            ),
            lock_root: build_scheduled_task_lock_root(
                ScheduledTaskLockRootConstructorParamsOverrides::default(),
            ),
            supervisor_deadline_millis: DEFAULT_SUPERVISOR_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            initial_retry_backoff_millis: DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS,
            max_retry_backoff_millis: DEFAULT_MAX_RETRY_BACKOFF_MILLIS,
        },
    }
}

/// Persisted regression fixture replayed by `src/settings/test.rs` and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTaskSettingsRegressionCase {
    /// Human-readable diagnostic label for the persisted fixture.
    pub label: &'static str,
    /// Untrusted JSON document payload replayed into [`admit_scheduled_task_settings`].
    pub payload: Value,
    /// Exact expected pre-fold configuration refusal.
    pub expected_error: ScheduledTaskSettingsError,
}

/// Returns the deterministic persisted regression corpus for [`admit_scheduled_task_settings`].
pub fn persisted_scheduled_task_settings_regression_cases()
-> Vec<ScheduledTaskSettingsRegressionCase> {
    let mut excess_keys_map = Map::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        excess_keys_map.insert(format!("k{idx:02}"), Value::String("v".to_owned()));
    }

    let oversized_string = "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES);
    let wide_array = Value::Array(vec![json!(1); MAX_SETTINGS_JSON_NODES]);

    vec![
        ScheduledTaskSettingsRegressionCase {
            label: "depth_exceeds_max",
            payload: json!([[[[[]]]]]),
            expected_error: ScheduledTaskSettingsError::DocumentExceedsMaxDepth {
                actual_depth: MAX_SETTINGS_JSON_DEPTH.saturating_add(1),
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "nodes_exceed_max",
            payload: wide_array,
            expected_error: ScheduledTaskSettingsError::DocumentExceedsMaxNodes {
                actual_nodes: MAX_SETTINGS_JSON_NODES.saturating_add(1),
                max_nodes: MAX_SETTINGS_JSON_NODES,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "bytes_exceed_max",
            payload: json!({
                "schema_version": "v1",
                "lock_root": oversized_string,
            }),
            expected_error: ScheduledTaskSettingsError::DocumentExceedsMaxBytes {
                actual_bytes: 4_130,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "root_not_object",
            payload: json!(["v1"]),
            expected_error: ScheduledTaskSettingsError::DocumentNotObject,
        },
        ScheduledTaskSettingsRegressionCase {
            label: "object_exceeds_max_keys",
            payload: Value::Object(excess_keys_map),
            expected_error: ScheduledTaskSettingsError::ObjectExceedsMaxKeys {
                actual_keys: MAX_SETTINGS_OBJECT_KEYS.saturating_add(1),
                max_keys: MAX_SETTINGS_OBJECT_KEYS,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "non_configurable_platform_key",
            payload: json!({
                "schema_version": "v1",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
                "host_platform": "linux",
            }),
            expected_error: ScheduledTaskSettingsError::UnknownField {
                field: "host_platform".to_owned(),
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "missing_lock_root",
            payload: json!({
                "schema_version": "v1",
            }),
            expected_error: ScheduledTaskSettingsError::MissingRequiredField {
                field: ScheduledTaskSettingsField::LockRoot,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "invalid_retry_attempts_type",
            payload: json!({
                "schema_version": "v1",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
                "max_retry_attempts": -1,
            }),
            expected_error: ScheduledTaskSettingsError::InvalidFieldType {
                field: ScheduledTaskSettingsField::MaxRetryAttempts,
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "unsupported_schema_version",
            payload: json!({
                "schema_version": "v2",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
            }),
            expected_error: ScheduledTaskSettingsError::UnknownIdentifierName {
                domain: ScheduledTaskSettingsDomain::SchemaVersion,
                unrecognized_name: "v2".to_owned(),
            },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "invalid_task_name_traversal",
            payload: json!({
                "schema_version": "v1",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
                "task_name": "bad..task",
            }),
            expected_error: ScheduledTaskSettingsError::InvalidTaskName(
                LifecycleDeclarationError::InvalidUnitName { byte_length: 9 },
            ),
        },
        ScheduledTaskSettingsRegressionCase {
            label: "invalid_task_folder_prefix_unc",
            payload: json!({
                "schema_version": "v1",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
                "task_folder_prefix": "\\\\ChainTorrent",
            }),
            expected_error: ScheduledTaskSettingsError::InvalidTaskFolderPrefix { byte_length: 14 },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "invalid_lock_root_unc",
            payload: json!({
                "schema_version": "v1",
                "lock_root": "\\\\server\\share\\locks",
            }),
            expected_error: ScheduledTaskSettingsError::InvalidLockRoot { byte_length: 20 },
        },
        ScheduledTaskSettingsRegressionCase {
            label: "backoff_exceeds_deadline",
            payload: json!({
                "schema_version": "v1",
                "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
                "supervisor_deadline_millis": 500,
                "initial_retry_backoff_millis": 100,
                "max_retry_backoff_millis": 1_000,
            }),
            expected_error: ScheduledTaskSettingsError::BackoffExceedsSupervisorDeadline {
                max_retry_backoff_millis: 1_000,
                supervisor_deadline_millis: 500,
            },
        },
    ]
}
