//! Test-support builders, `Option`-override structs, valid JSON document builders, standalone function mocks, and JSON document invalidator for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleUnitName,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_unit_name,
};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesParams,
    AdmitSystemdLifecycleSettingsDeps, AdmitSystemdLifecycleSettingsParams,
    DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS, DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    DEFAULT_SYSTEMD_RETRY_ATTEMPTS, DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS, DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    DEFAULT_SYSTEMD_UNIT_NAMESPACE, MAX_SYSTEMD_RETRY_ATTEMPTS, SYSTEMD_SETTINGS_SCHEMA_VERSION,
    SystemdLifecycleSettings, SystemdLifecycleSettingsConstructorParams,
    SystemdLifecycleSettingsError, SystemdLifecycleSettingsRegressionCase,
    SystemdLifecycleSettingsReturn, SystemdSettingsField, SystemdSettingsSchemaVersion,
};

/// Test-support override struct for [`AdmitSystemdLifecycleSettingsDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSystemdLifecycleSettingsDepsOverrides {}

/// Builds an [`AdmitSystemdLifecycleSettingsDeps`] value from overrides.
#[must_use]
pub const fn build_admit_systemd_lifecycle_settings_deps(
    _overrides: AdmitSystemdLifecycleSettingsDepsOverrides,
) -> AdmitSystemdLifecycleSettingsDeps {
    AdmitSystemdLifecycleSettingsDeps {}
}

/// Test-support override struct for [`AdmitSystemdLifecycleSettingsParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSystemdLifecycleSettingsParamsOverrides {}

/// Builds an [`AdmitSystemdLifecycleSettingsParams`] value from overrides.
#[must_use]
pub const fn build_admit_systemd_lifecycle_settings_params(
    _overrides: AdmitSystemdLifecycleSettingsParamsOverrides,
) -> AdmitSystemdLifecycleSettingsParams {
    AdmitSystemdLifecycleSettingsParams {}
}

/// Test-support override struct for [`AdmitSystemdLifecycleSettingsBytesDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSystemdLifecycleSettingsBytesDepsOverrides {}

/// Builds an [`AdmitSystemdLifecycleSettingsBytesDeps`] value from overrides.
#[must_use]
pub const fn build_admit_systemd_lifecycle_settings_bytes_deps(
    _overrides: AdmitSystemdLifecycleSettingsBytesDepsOverrides,
) -> AdmitSystemdLifecycleSettingsBytesDeps {
    AdmitSystemdLifecycleSettingsBytesDeps {}
}

/// Test-support override struct for [`AdmitSystemdLifecycleSettingsBytesParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitSystemdLifecycleSettingsBytesParamsOverrides {}

/// Builds an [`AdmitSystemdLifecycleSettingsBytesParams`] value from overrides.
#[must_use]
pub const fn build_admit_systemd_lifecycle_settings_bytes_params(
    _overrides: AdmitSystemdLifecycleSettingsBytesParamsOverrides,
) -> AdmitSystemdLifecycleSettingsBytesParams {
    AdmitSystemdLifecycleSettingsBytesParams {}
}

/// Test-support override struct for [`SystemdLifecycleSettingsConstructorParams`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemdLifecycleSettingsConstructorParamsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<SystemdSettingsSchemaVersion>,
    /// Optional override for `unit_namespace`.
    pub unit_namespace: Option<String>,
    /// Optional override for `lock_root_dir`.
    pub lock_root_dir: Option<String>,
    /// Optional override for `unit_file_root_dir`.
    pub unit_file_root_dir: Option<String>,
    /// Optional override for `allowed_privilege_scopes`.
    pub allowed_privilege_scopes: Option<BTreeSet<LifecyclePrivilegeScope>>,
    /// Optional override for `allowed_lock_scopes`.
    pub allowed_lock_scopes: Option<BTreeSet<LifecycleLockScope>>,
    /// Optional override for `default_restart_policy`.
    pub default_restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional override for `lock_lease_ttl_millis`.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional override for `supervisor_deadline_millis`.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional override for `systemctl_shutdown_grace_millis`.
    pub systemctl_shutdown_grace_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_base_backoff_millis: Option<Option<u64>>,
    /// Optional override for `retry_max_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_max_backoff_millis: Option<Option<u64>>,
}

/// Builds a [`SystemdLifecycleSettingsConstructorParams`] value from fail-closed defaults and overrides.
#[must_use]
pub fn build_systemd_lifecycle_settings_constructor_params(
    overrides: SystemdLifecycleSettingsConstructorParamsOverrides,
) -> SystemdLifecycleSettingsConstructorParams {
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_SYSTEMD_RETRY_ATTEMPTS);
    let default_base = if max_retry_attempts > 0 {
        Some(DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS)
    } else {
        None
    };
    let default_max = if max_retry_attempts > 0 {
        Some(DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS)
    } else {
        None
    };
    SystemdLifecycleSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(SystemdSettingsSchemaVersion::V1),
        unit_namespace: overrides
            .unit_namespace
            .unwrap_or_else(|| DEFAULT_SYSTEMD_UNIT_NAMESPACE.to_owned()),
        lock_root_dir: overrides
            .lock_root_dir
            .unwrap_or_else(|| DEFAULT_SYSTEMD_LOCK_ROOT_DIR.to_owned()),
        unit_file_root_dir: overrides
            .unit_file_root_dir
            .unwrap_or_else(|| DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR.to_owned()),
        allowed_privilege_scopes: overrides
            .allowed_privilege_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])),
        allowed_lock_scopes: overrides
            .allowed_lock_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])),
        default_restart_policy: overrides
            .default_restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        lock_lease_ttl_millis: overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS),
        supervisor_deadline_millis: overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS),
        systemctl_shutdown_grace_millis: overrides
            .systemctl_shutdown_grace_millis
            .unwrap_or(DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS),
        max_retry_attempts,
        retry_base_backoff_millis: overrides.retry_base_backoff_millis.unwrap_or(default_base),
        retry_max_backoff_millis: overrides.retry_max_backoff_millis.unwrap_or(default_max),
    }
}

/// Test-support override struct for [`SystemdLifecycleSettings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemdLifecycleSettingsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<SystemdSettingsSchemaVersion>,
    /// Optional override for `unit_namespace`.
    pub unit_namespace: Option<LifecycleUnitName>,
    /// Optional override for `lock_root_dir`.
    pub lock_root_dir: Option<String>,
    /// Optional override for `unit_file_root_dir`.
    pub unit_file_root_dir: Option<String>,
    /// Optional override for `allowed_privilege_scopes`.
    pub allowed_privilege_scopes: Option<BTreeSet<LifecyclePrivilegeScope>>,
    /// Optional override for `allowed_lock_scopes`.
    pub allowed_lock_scopes: Option<BTreeSet<LifecycleLockScope>>,
    /// Optional override for `default_restart_policy`.
    pub default_restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional override for `lock_lease_ttl_millis`.
    pub lock_lease_ttl_millis: Option<u64>,
    /// Optional override for `supervisor_deadline_millis`.
    pub supervisor_deadline_millis: Option<u64>,
    /// Optional override for `systemctl_shutdown_grace_millis`.
    pub systemctl_shutdown_grace_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_base_backoff_millis: Option<Option<u64>>,
    /// Optional override for `retry_max_backoff_millis` (`Some(None)` explicitly clears).
    pub retry_max_backoff_millis: Option<Option<u64>>,
}

/// Builds a [`SystemdLifecycleSettings`] value from fail-closed defaults and explicit test-support overrides.
#[must_use]
pub fn build_systemd_lifecycle_settings(
    overrides: SystemdLifecycleSettingsOverrides,
) -> SystemdLifecycleSettings {
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_SYSTEMD_RETRY_ATTEMPTS);
    let default_base = if max_retry_attempts > 0 {
        Some(DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS)
    } else {
        None
    };
    let default_max = if max_retry_attempts > 0 {
        Some(DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS)
    } else {
        None
    };
    let unit_namespace = overrides.unit_namespace.unwrap_or_else(|| {
        build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
            name: Some(DEFAULT_SYSTEMD_UNIT_NAMESPACE.to_owned()),
        })
    });
    SystemdLifecycleSettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(SystemdSettingsSchemaVersion::V1),
        unit_namespace,
        lock_root_dir: overrides
            .lock_root_dir
            .unwrap_or_else(|| DEFAULT_SYSTEMD_LOCK_ROOT_DIR.to_owned()),
        unit_file_root_dir: overrides
            .unit_file_root_dir
            .unwrap_or_else(|| DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR.to_owned()),
        allowed_privilege_scopes: overrides
            .allowed_privilege_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])),
        allowed_lock_scopes: overrides
            .allowed_lock_scopes
            .unwrap_or_else(|| BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])),
        default_restart_policy: overrides
            .default_restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        lock_lease_ttl_millis: overrides
            .lock_lease_ttl_millis
            .unwrap_or(DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS),
        supervisor_deadline_millis: overrides
            .supervisor_deadline_millis
            .unwrap_or(DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS),
        systemctl_shutdown_grace_millis: overrides
            .systemctl_shutdown_grace_millis
            .unwrap_or(DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS),
        max_retry_attempts,
        retry_base_backoff_millis: overrides.retry_base_backoff_millis.unwrap_or(default_base),
        retry_max_backoff_millis: overrides.retry_max_backoff_millis.unwrap_or(default_max),
    }
}

/// Test-support override struct for [`SystemdLifecycleSettingsRegressionCase`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemdLifecycleSettingsRegressionCaseOverrides {
    /// Optional override for `label`.
    pub label: Option<String>,
    /// Optional override for `raw_bytes`.
    pub raw_bytes: Option<Vec<u8>>,
    /// Optional override for `expected_error`.
    pub expected_error: Option<SystemdLifecycleSettingsError>,
}

/// Builds a [`SystemdLifecycleSettingsRegressionCase`] from defaults and overrides.
#[must_use]
pub fn build_systemd_lifecycle_settings_regression_case(
    overrides: SystemdLifecycleSettingsRegressionCaseOverrides,
) -> SystemdLifecycleSettingsRegressionCase {
    SystemdLifecycleSettingsRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| "empty-settings-document".to_owned()),
        raw_bytes: overrides.raw_bytes.unwrap_or_default(),
        expected_error: overrides
            .expected_error
            .unwrap_or(SystemdLifecycleSettingsError::EmptySettingsDocument),
    }
}

/// Standalone function mock matching [`super::AdmitSystemdLifecycleSettingsFn`].
pub fn mock_admit_systemd_lifecycle_settings(
    _deps: &AdmitSystemdLifecycleSettingsDeps,
    _params: AdmitSystemdLifecycleSettingsParams,
    _payload: &Value,
) -> SystemdLifecycleSettingsReturn {
    Ok(build_systemd_lifecycle_settings(
        SystemdLifecycleSettingsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::AdmitSystemdLifecycleSettingsBytesFn`].
pub fn mock_admit_systemd_lifecycle_settings_bytes(
    _deps: &AdmitSystemdLifecycleSettingsBytesDeps,
    _params: AdmitSystemdLifecycleSettingsBytesParams,
    _payload: &[u8],
) -> SystemdLifecycleSettingsReturn {
    Ok(build_systemd_lifecycle_settings(
        SystemdLifecycleSettingsOverrides::default(),
    ))
}

/// Serializes a [`SystemdLifecycleSettingsConstructorParams`] instance into a canonical JSON object.
#[must_use]
pub fn systemd_lifecycle_settings_params_to_json_value(
    params: &SystemdLifecycleSettingsConstructorParams,
) -> Value {
    let privilege_scopes: Vec<Value> = params
        .allowed_privilege_scopes
        .iter()
        .map(|scope| Value::String(scope.name().to_owned()))
        .collect();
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
        "unit_namespace".to_owned(),
        Value::String(params.unit_namespace.clone()),
    );
    map.insert(
        "lock_root_dir".to_owned(),
        Value::String(params.lock_root_dir.clone()),
    );
    map.insert(
        "unit_file_root_dir".to_owned(),
        Value::String(params.unit_file_root_dir.clone()),
    );
    map.insert(
        "allowed_privilege_scopes".to_owned(),
        Value::Array(privilege_scopes),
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
        "systemctl_shutdown_grace_millis".to_owned(),
        json!(params.systemctl_shutdown_grace_millis),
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

/// Builds a suite of valid JSON settings documents spanning both privilege scopes, both lock scopes, all three restart policies, and both zero-retry and bounded-retry profiles.
#[must_use]
pub fn build_valid_systemd_settings_json_profiles() -> Vec<Value> {
    let mut profiles = Vec::new();
    profiles.push(json!({ "schema_version": SYSTEMD_SETTINGS_SCHEMA_VERSION }));
    for privilege_scope in LifecyclePrivilegeScope::ALL {
        for lock_scope in LifecycleLockScope::ALL {
            for restart_policy in LifecycleRestartPolicy::ALL {
                for retry_attempts in [0_u8, MAX_SYSTEMD_RETRY_ATTEMPTS] {
                    let params = build_systemd_lifecycle_settings_constructor_params(
                        SystemdLifecycleSettingsConstructorParamsOverrides {
                            allowed_privilege_scopes: Some(BTreeSet::from([privilege_scope])),
                            allowed_lock_scopes: Some(BTreeSet::from([lock_scope])),
                            default_restart_policy: Some(restart_policy),
                            max_retry_attempts: Some(retry_attempts),
                            ..SystemdLifecycleSettingsConstructorParamsOverrides::default()
                        },
                    );
                    profiles.push(systemd_lifecycle_settings_params_to_json_value(&params));
                }
            }
        }
    }
    profiles
}

/// Targeted JSON document corruptions applied by [`invalidate_systemd_lifecycle_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemdLifecycleSettingsDocumentCorruptions {
    /// Replaces the entire root JSON object with a non-object value when set.
    pub replace_root_with: Option<Value>,
    /// Inserts an arbitrary key/value pair into the JSON object when set.
    pub insert_extra_entry: Option<(String, Value)>,
    /// Overwrites a declared field's JSON value when set.
    pub override_field: Option<(SystemdSettingsField, Value)>,
    /// Removes a declared field from the JSON object when set.
    pub remove_field: Option<SystemdSettingsField>,
    /// Sets a second declared field override for multi-field invariant tests when set.
    pub secondary_override_field: Option<(SystemdSettingsField, Value)>,
}

/// Produces a deliberately corrupted settings JSON document starting from canonical valid defaults.
#[must_use]
pub fn invalidate_systemd_lifecycle_settings_document(
    corruptions: SystemdLifecycleSettingsDocumentCorruptions,
) -> Value {
    if let Some(root) = corruptions.replace_root_with {
        return root;
    }

    let base = build_systemd_lifecycle_settings_constructor_params(
        SystemdLifecycleSettingsConstructorParamsOverrides::default(),
    );
    let mut object = match systemd_lifecycle_settings_params_to_json_value(&base) {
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
