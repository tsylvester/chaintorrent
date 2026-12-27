//! Test-support builders, `Option`-override structs, valid JSON document builders, standalone function mocks, and JSON document invalidator for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleRestartPolicy, LifecycleUnitName,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_unit_name,
};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitWindowsServiceLifecycleSettingsBytesDeps, AdmitWindowsServiceLifecycleSettingsBytesParams,
    AdmitWindowsServiceLifecycleSettingsDeps, AdmitWindowsServiceLifecycleSettingsParams,
    DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS, DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    DEFAULT_WINDOWS_SERVICE_NAME_PREFIX, DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS,
    DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION, WindowsServiceLifecycleSettings,
    WindowsServiceLifecycleSettingsConstructorParams, WindowsServiceLifecycleSettingsError,
    WindowsServiceLifecycleSettingsRegressionCase, WindowsServiceLifecycleSettingsReturn,
    WindowsServiceSettingsField, WindowsServiceSettingsSchemaVersion,
};

/// Test-support override struct for [`AdmitWindowsServiceLifecycleSettingsDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsDepsOverrides {}

/// Builds an [`AdmitWindowsServiceLifecycleSettingsDeps`] value from overrides.
#[must_use]
pub const fn build_admit_windows_service_lifecycle_settings_deps(
    _overrides: AdmitWindowsServiceLifecycleSettingsDepsOverrides,
) -> AdmitWindowsServiceLifecycleSettingsDeps {
    AdmitWindowsServiceLifecycleSettingsDeps {}
}

/// Test-support override struct for [`AdmitWindowsServiceLifecycleSettingsParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsParamsOverrides {}

/// Builds an [`AdmitWindowsServiceLifecycleSettingsParams`] value from overrides.
#[must_use]
pub const fn build_admit_windows_service_lifecycle_settings_params(
    _overrides: AdmitWindowsServiceLifecycleSettingsParamsOverrides,
) -> AdmitWindowsServiceLifecycleSettingsParams {
    AdmitWindowsServiceLifecycleSettingsParams {}
}

/// Test-support override struct for [`AdmitWindowsServiceLifecycleSettingsBytesDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides {}

/// Builds an [`AdmitWindowsServiceLifecycleSettingsBytesDeps`] value from overrides.
#[must_use]
pub const fn build_admit_windows_service_lifecycle_settings_bytes_deps(
    _overrides: AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides,
) -> AdmitWindowsServiceLifecycleSettingsBytesDeps {
    AdmitWindowsServiceLifecycleSettingsBytesDeps {}
}

/// Test-support override struct for [`AdmitWindowsServiceLifecycleSettingsBytesParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides {}

/// Builds an [`AdmitWindowsServiceLifecycleSettingsBytesParams`] value from overrides.
#[must_use]
pub const fn build_admit_windows_service_lifecycle_settings_bytes_params(
    _overrides: AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides,
) -> AdmitWindowsServiceLifecycleSettingsBytesParams {
    AdmitWindowsServiceLifecycleSettingsBytesParams {}
}

/// Test-support override struct for [`WindowsServiceLifecycleSettingsConstructorParams`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsConstructorParamsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<WindowsServiceSettingsSchemaVersion>,
    /// Optional override for `service_name_prefix`.
    pub service_name_prefix: Option<String>,
    /// Optional override for `lock_root_dir`.
    pub lock_root_dir: Option<String>,
    /// Optional override for `allowed_lock_scopes`.
    pub allowed_lock_scopes: Option<BTreeSet<LifecycleLockScope>>,
    /// Optional override for `default_restart_policy`.
    pub default_restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional override for `lock_lease_ttl_millis`.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional override for `supervisor_deadline_millis`.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional override for `scm_shutdown_grace_millis`.
    pub scm_shutdown_grace_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_base_backoff_millis: Option<Option<u64>>,
    /// Optional override for `retry_max_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_max_backoff_millis: Option<Option<u64>>,
}

/// Builds a [`WindowsServiceLifecycleSettingsConstructorParams`] value from fail-closed defaults and overrides.
#[must_use]
pub fn build_windows_service_lifecycle_settings_constructor_params(
    overrides: WindowsServiceLifecycleSettingsConstructorParamsOverrides,
) -> WindowsServiceLifecycleSettingsConstructorParams {
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS);
    let default_base = if max_retry_attempts > 0 {
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS)
    } else {
        None
    };
    let default_max = if max_retry_attempts > 0 {
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS)
    } else {
        None
    };
    WindowsServiceLifecycleSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(WindowsServiceSettingsSchemaVersion::V1),
        service_name_prefix: overrides
            .service_name_prefix
            .unwrap_or_else(|| DEFAULT_WINDOWS_SERVICE_NAME_PREFIX.to_owned()),
        lock_root_dir: overrides
            .lock_root_dir
            .unwrap_or_else(|| DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR.to_owned()),
        allowed_lock_scopes: overrides
            .allowed_lock_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        default_restart_policy: overrides
            .default_restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        lock_lease_ttl_millis: overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS),
        supervisor_deadline_millis: overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS),
        scm_shutdown_grace_millis: overrides
            .scm_shutdown_grace_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS),
        max_retry_attempts,
        retry_base_backoff_millis: overrides.retry_base_backoff_millis.unwrap_or(default_base),
        retry_max_backoff_millis: overrides.retry_max_backoff_millis.unwrap_or(default_max),
    }
}

/// Test-support override struct for [`WindowsServiceLifecycleSettings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<WindowsServiceSettingsSchemaVersion>,
    /// Optional override for `service_name_prefix`.
    pub service_name_prefix: Option<LifecycleUnitName>,
    /// Optional override for `lock_root_dir`.
    pub lock_root_dir: Option<String>,
    /// Optional override for `allowed_lock_scopes`.
    pub allowed_lock_scopes: Option<BTreeSet<LifecycleLockScope>>,
    /// Optional override for `default_restart_policy`.
    pub default_restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional override for `lock_lease_ttl_millis`.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional override for `supervisor_deadline_millis`.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional override for `scm_shutdown_grace_millis`.
    pub scm_shutdown_grace_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_base_backoff_millis: Option<Option<u64>>,
    /// Optional override for `retry_max_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_max_backoff_millis: Option<Option<u64>>,
}

/// Builds a [`WindowsServiceLifecycleSettings`] value from fail-closed defaults and explicit test-support overrides.
#[must_use]
pub fn build_windows_service_lifecycle_settings(
    overrides: WindowsServiceLifecycleSettingsOverrides,
) -> WindowsServiceLifecycleSettings {
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS);
    let default_base = if max_retry_attempts > 0 {
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS)
    } else {
        None
    };
    let default_max = if max_retry_attempts > 0 {
        Some(DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS)
    } else {
        None
    };
    let service_name_prefix = overrides.service_name_prefix.unwrap_or_else(|| {
        build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
            name: Some(DEFAULT_WINDOWS_SERVICE_NAME_PREFIX.to_owned()),
        })
    });
    WindowsServiceLifecycleSettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(WindowsServiceSettingsSchemaVersion::V1),
        service_name_prefix,
        lock_root_dir: overrides
            .lock_root_dir
            .unwrap_or_else(|| DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR.to_owned()),
        allowed_lock_scopes: overrides
            .allowed_lock_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        default_restart_policy: overrides
            .default_restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        lock_lease_ttl_millis: overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS),
        supervisor_deadline_millis: overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS),
        scm_shutdown_grace_millis: overrides
            .scm_shutdown_grace_millis
            .unwrap_or(DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS),
        max_retry_attempts,
        retry_base_backoff_millis: overrides.retry_base_backoff_millis.unwrap_or(default_base),
        retry_max_backoff_millis: overrides.retry_max_backoff_millis.unwrap_or(default_max),
    }
}

/// Test-support override struct for [`WindowsServiceLifecycleSettingsRegressionCase`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsRegressionCaseOverrides {
    /// Optional override for `label`.
    pub label: Option<String>,
    /// Optional override for `raw_bytes`.
    pub raw_bytes: Option<Vec<u8>>,
    /// Optional override for `expected_error`.
    pub expected_error: Option<WindowsServiceLifecycleSettingsError>,
}

/// Builds a [`WindowsServiceLifecycleSettingsRegressionCase`] from defaults and overrides.
#[must_use]
pub fn build_windows_service_lifecycle_settings_regression_case(
    overrides: WindowsServiceLifecycleSettingsRegressionCaseOverrides,
) -> WindowsServiceLifecycleSettingsRegressionCase {
    WindowsServiceLifecycleSettingsRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| "empty-settings-document".to_owned()),
        raw_bytes: overrides.raw_bytes.unwrap_or_default(),
        expected_error: overrides
            .expected_error
            .unwrap_or(WindowsServiceLifecycleSettingsError::EmptySettingsDocument),
    }
}

/// Standalone function mock matching [`super::AdmitWindowsServiceLifecycleSettingsFn`].
pub fn mock_admit_windows_service_lifecycle_settings(
    _deps: &AdmitWindowsServiceLifecycleSettingsDeps,
    _params: AdmitWindowsServiceLifecycleSettingsParams,
    _payload: &Value,
) -> WindowsServiceLifecycleSettingsReturn {
    Ok(build_windows_service_lifecycle_settings(
        WindowsServiceLifecycleSettingsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::AdmitWindowsServiceLifecycleSettingsBytesFn`].
pub fn mock_admit_windows_service_lifecycle_settings_bytes(
    _deps: &AdmitWindowsServiceLifecycleSettingsBytesDeps,
    _params: AdmitWindowsServiceLifecycleSettingsBytesParams,
    _payload: &[u8],
) -> WindowsServiceLifecycleSettingsReturn {
    Ok(build_windows_service_lifecycle_settings(
        WindowsServiceLifecycleSettingsOverrides::default(),
    ))
}

/// Serializes a [`WindowsServiceLifecycleSettingsConstructorParams`] instance into a canonical JSON object.
#[must_use]
pub fn windows_service_lifecycle_settings_params_to_json_value(
    params: &WindowsServiceLifecycleSettingsConstructorParams,
) -> Value {
    let lock_scopes: Vec<Value> = params
        .allowed_lock_scopes
        .iter()
        .map(|scope| Value::String(scope.name().to_owned()))
        .collect();

    let mut map = Map::new();
    map.insert(
        "schema_version".to_owned(),
        Value::String(params.schema_version.name().to_owned()),
    );
    map.insert(
        "service_name_prefix".to_owned(),
        Value::String(params.service_name_prefix.clone()),
    );
    map.insert(
        "lock_root_dir".to_owned(),
        Value::String(params.lock_root_dir.clone()),
    );
    map.insert("allowed_lock_scopes".to_owned(), Value::Array(lock_scopes));
    map.insert(
        "default_restart_policy".to_owned(),
        Value::String(params.default_restart_policy.name().to_owned()),
    );
    map.insert(
        "lock_lease_ttl_millis".to_owned(),
        json!(params.lock_lease_ttl_millis),
    );
    map.insert(
        "supervisor_deadline_millis".to_owned(),
        json!(params.supervisor_deadline_millis),
    );
    map.insert(
        "scm_shutdown_grace_millis".to_owned(),
        json!(params.scm_shutdown_grace_millis),
    );
    map.insert(
        "max_retry_attempts".to_owned(),
        json!(params.max_retry_attempts),
    );
    if let Some(base_millis) = params.retry_base_backoff_millis {
        map.insert("retry_base_backoff_millis".to_owned(), json!(base_millis));
    }
    if let Some(max_millis) = params.retry_max_backoff_millis {
        map.insert("retry_max_backoff_millis".to_owned(), json!(max_millis));
    }
    Value::Object(map)
}

/// Builds a suite of valid JSON settings documents spanning both lock scopes, all three restart policies, and both zero-retry and bounded-retry profiles.
#[must_use]
pub fn build_valid_windows_service_settings_json_profiles() -> Vec<Value> {
    let mut profiles = Vec::new();
    profiles.push(json!({ "schema_version": WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION }));
    for lock_scope in LifecycleLockScope::ALL {
        for restart_policy in LifecycleRestartPolicy::ALL {
            for retry_attempts in [0_u8, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS] {
                let params = build_windows_service_lifecycle_settings_constructor_params(
                    WindowsServiceLifecycleSettingsConstructorParamsOverrides {
                        allowed_lock_scopes: Some(BTreeSet::from([lock_scope])),
                        default_restart_policy: Some(restart_policy),
                        max_retry_attempts: Some(retry_attempts),
                        ..WindowsServiceLifecycleSettingsConstructorParamsOverrides::default()
                    },
                );
                profiles.push(windows_service_lifecycle_settings_params_to_json_value(
                    &params,
                ));
            }
        }
    }
    profiles
}

/// Targeted JSON document corruptions applied by [`invalidate_windows_service_lifecycle_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsDocumentCorruptions {
    /// Replaces the entire root JSON object with a non-object value when set.
    pub replace_root_with: Option<Value>,
    /// Inserts an arbitrary key/value pair into the JSON object when set.
    pub insert_extra_entry: Option<(String, Value)>,
    /// Overwrites a declared field's JSON value when set.
    pub override_field: Option<(WindowsServiceSettingsField, Value)>,
    /// Removes a declared field from the JSON object when set.
    pub remove_field: Option<WindowsServiceSettingsField>,
    /// Sets a second declared field override for multi-field invariant tests when set.
    pub secondary_override_field: Option<(WindowsServiceSettingsField, Value)>,
}

/// Produces a deliberately corrupted settings JSON document starting from canonical valid defaults.
#[must_use]
pub fn invalidate_windows_service_lifecycle_settings_document(
    corruptions: WindowsServiceLifecycleSettingsDocumentCorruptions,
) -> Value {
    if let Some(root) = corruptions.replace_root_with {
        return root;
    }

    let base = build_windows_service_lifecycle_settings_constructor_params(
        WindowsServiceLifecycleSettingsConstructorParamsOverrides::default(),
    );
    let mut object = match windows_service_lifecycle_settings_params_to_json_value(&base) {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Map::new()
        }
    };

    if let Some(field) = corruptions.remove_field {
        object.remove(field.name());
    }
    if let Some((field, value)) = corruptions.override_field {
        object.insert(field.name().to_owned(), value);
    }
    if let Some((field, value)) = corruptions.secondary_override_field {
        object.insert(field.name().to_owned(), value);
    }
    if let Some((key, value)) = corruptions.insert_extra_entry {
        object.insert(key, value);
    }

    Value::Object(object)
}
