//! Private validation and JSON-narrowing helpers backing [`super::SystemdLifecycleSettings::try_new`] and [`super::admit_systemd_lifecycle_settings`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleLockScope, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    LifecycleUnitName, LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS, DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    DEFAULT_SYSTEMD_RETRY_ATTEMPTS, DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS, DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    DEFAULT_SYSTEMD_UNIT_NAMESPACE, MAX_SYSTEMD_POSIX_ROOT_BYTES, MAX_SYSTEMD_RETRY_ATTEMPTS,
    MAX_SYSTEMD_RETRY_BACKOFF_MILLIS, MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    MAX_SYSTEMD_UNIT_NAMESPACE_BYTES, MIN_SYSTEMD_POSIX_ROOT_BYTES,
    MIN_SYSTEMD_RETRY_BACKOFF_MILLIS, MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS, SystemdLifecycleSettings,
    SystemdLifecycleSettingsConstructorParams, SystemdLifecycleSettingsError,
    SystemdLifecycleSettingsReturn, SystemdSettingsField, SystemdSettingsSchemaVersion,
    SystemdSettingsValueKind,
};

fn is_valid_posix_root_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < MIN_SYSTEMD_POSIX_ROOT_BYTES || bytes.len() > MAX_SYSTEMD_POSIX_ROOT_BYTES {
        return false;
    }
    if bytes.first() != Some(&b'/') || bytes.last() == Some(&b'/') {
        return false;
    }
    if path.contains("//") || path.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn read_optional_string(
    map: &Map<String, Value>,
    field: SystemdSettingsField,
    default: &str,
) -> Result<String, SystemdLifecycleSettingsError> {
    match map.get(field.name()) {
        None => Ok(default.to_owned()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field,
            expected: SystemdSettingsValueKind::String,
        }),
    }
}

fn read_u64_value(
    value: &Value,
    field: SystemdSettingsField,
) -> Result<u64, SystemdLifecycleSettingsError> {
    let Value::Number(number) = value else {
        return Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field,
            expected: SystemdSettingsValueKind::UnsignedInteger,
        });
    };
    number
        .as_u64()
        .ok_or(SystemdLifecycleSettingsError::IntegerOutOfTypeRange { field })
}

fn read_optional_u64(
    map: &Map<String, Value>,
    field: SystemdSettingsField,
    default: u64,
) -> Result<u64, SystemdLifecycleSettingsError> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => read_u64_value(value, field),
    }
}

fn read_optional_u8(
    map: &Map<String, Value>,
    field: SystemdSettingsField,
    default: u8,
) -> Result<u8, SystemdLifecycleSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default);
    };
    let narrowed = read_u64_value(value, field)?;
    u8::try_from(narrowed)
        .map_err(|_| SystemdLifecycleSettingsError::IntegerOutOfTypeRange { field })
}

fn read_optional_scope_set<T, F>(
    map: &Map<String, Value>,
    field: SystemdSettingsField,
    default_entry: T,
    admit: F,
) -> Result<BTreeSet<T>, SystemdLifecycleSettingsError>
where
    T: Ord,
    F: Fn(&str) -> Result<T, LifecycleDeclarationError>,
{
    let Some(raw) = map.get(field.name()) else {
        return Ok(BTreeSet::from([default_entry]));
    };
    let Value::Array(items) = raw else {
        return Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field,
            expected: SystemdSettingsValueKind::StringArray,
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Value::String(text) = item else {
            return Err(SystemdLifecycleSettingsError::InvalidFieldType {
                field,
                expected: SystemdSettingsValueKind::StringArray,
            });
        };
        let admitted = admit(text).map_err(SystemdLifecycleSettingsError::Declaration)?;
        if !set.insert(admitted) {
            return Err(SystemdLifecycleSettingsError::DuplicateListEntry { field });
        }
    }
    Ok(set)
}

pub(super) fn validate_constructor_params(
    params: SystemdLifecycleSettingsConstructorParams,
) -> SystemdLifecycleSettingsReturn {
    let unit_namespace = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: params.unit_namespace,
    })
    .map_err(SystemdLifecycleSettingsError::Declaration)?;
    if unit_namespace.as_str().len() > MAX_SYSTEMD_UNIT_NAMESPACE_BYTES {
        return Err(SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum {
            actual_bytes: unit_namespace.as_str().len(),
            max_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
        });
    }
    if !is_valid_posix_root_path(&params.lock_root_dir) {
        return Err(SystemdLifecycleSettingsError::InvalidPosixRootPath {
            field: SystemdSettingsField::LockRootDir,
        });
    }
    if !is_valid_posix_root_path(&params.unit_file_root_dir) {
        return Err(SystemdLifecycleSettingsError::InvalidPosixRootPath {
            field: SystemdSettingsField::UnitFileRootDir,
        });
    }
    if params.lock_root_dir == params.unit_file_root_dir {
        return Err(SystemdLifecycleSettingsError::CoincidentRootPaths);
    }
    if params.allowed_privilege_scopes.is_empty() {
        return Err(SystemdLifecycleSettingsError::EmptyAllowedSet {
            field: SystemdSettingsField::AllowedPrivilegeScopes,
        });
    }
    if params.allowed_lock_scopes.is_empty() {
        return Err(SystemdLifecycleSettingsError::EmptyAllowedSet {
            field: SystemdSettingsField::AllowedLockScopes,
        });
    }
    if !(MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS)
        .contains(&params.lock_lease_ttl_millis)
    {
        return Err(SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange {
            millis: params.lock_lease_ttl_millis,
            min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        });
    }
    if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
        .contains(&params.supervisor_deadline_millis)
    {
        return Err(
            SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: params.supervisor_deadline_millis,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            },
        );
    }
    if !(MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS..=MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS)
        .contains(&params.systemctl_shutdown_grace_millis)
    {
        return Err(SystemdLifecycleSettingsError::ShutdownGraceOutOfRange {
            millis: params.systemctl_shutdown_grace_millis,
            min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
            max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
        });
    }
    if params.systemctl_shutdown_grace_millis > params.supervisor_deadline_millis {
        return Err(
            SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                grace_millis: params.systemctl_shutdown_grace_millis,
                deadline_millis: params.supervisor_deadline_millis,
            },
        );
    }
    if params.max_retry_attempts > MAX_SYSTEMD_RETRY_ATTEMPTS {
        return Err(SystemdLifecycleSettingsError::RetryAttemptsOutOfRange {
            attempts: params.max_retry_attempts,
            max_attempts: MAX_SYSTEMD_RETRY_ATTEMPTS,
        });
    }
    if params.max_retry_attempts == 0 {
        if params.retry_base_backoff_millis.is_some() || params.retry_max_backoff_millis.is_some() {
            return Err(SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries);
        }
    } else {
        let Some(base_millis) = params.retry_base_backoff_millis else {
            return Err(
                SystemdLifecycleSettingsError::MissingRetryBackoffForRetries {
                    field: SystemdSettingsField::RetryBaseBackoffMillis,
                },
            );
        };
        let Some(max_millis) = params.retry_max_backoff_millis else {
            return Err(
                SystemdLifecycleSettingsError::MissingRetryBackoffForRetries {
                    field: SystemdSettingsField::RetryMaxBackoffMillis,
                },
            );
        };
        if !(MIN_SYSTEMD_RETRY_BACKOFF_MILLIS..=MAX_SYSTEMD_RETRY_BACKOFF_MILLIS)
            .contains(&base_millis)
        {
            return Err(SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange {
                millis: base_millis,
                min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
            });
        }
        if !(MIN_SYSTEMD_RETRY_BACKOFF_MILLIS..=MAX_SYSTEMD_RETRY_BACKOFF_MILLIS)
            .contains(&max_millis)
        {
            return Err(SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange {
                millis: max_millis,
                min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
            });
        }
        if max_millis < base_millis {
            return Err(SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
                base_millis,
                max_millis,
            });
        }
        if max_millis > params.supervisor_deadline_millis {
            return Err(
                SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                    max_backoff_millis: max_millis,
                    deadline_millis: params.supervisor_deadline_millis,
                },
            );
        }
    }

    Ok(SystemdLifecycleSettings {
        schema_version: params.schema_version,
        unit_namespace,
        lock_root_dir: params.lock_root_dir,
        unit_file_root_dir: params.unit_file_root_dir,
        allowed_privilege_scopes: params.allowed_privilege_scopes,
        allowed_lock_scopes: params.allowed_lock_scopes,
        default_restart_policy: params.default_restart_policy,
        lock_lease_ttl_millis: params.lock_lease_ttl_millis,
        supervisor_deadline_millis: params.supervisor_deadline_millis,
        systemctl_shutdown_grace_millis: params.systemctl_shutdown_grace_millis,
        max_retry_attempts: params.max_retry_attempts,
        retry_base_backoff_millis: params.retry_base_backoff_millis,
        retry_max_backoff_millis: params.retry_max_backoff_millis,
    })
}

pub(super) fn decode_json_object(
    map: &Map<String, Value>,
) -> Result<SystemdLifecycleSettingsConstructorParams, SystemdLifecycleSettingsError> {
    for key in map.keys() {
        SystemdSettingsField::try_from_name(key)?;
    }

    let Some(raw_schema_version) = map.get(SystemdSettingsField::SchemaVersion.name()) else {
        return Err(SystemdLifecycleSettingsError::MissingRequiredField {
            field: SystemdSettingsField::SchemaVersion,
        });
    };
    let Value::String(schema_version_str) = raw_schema_version else {
        return Err(SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::SchemaVersion,
            expected: SystemdSettingsValueKind::String,
        });
    };
    let schema_version = SystemdSettingsSchemaVersion::try_from_name(schema_version_str)?;

    let unit_namespace = read_optional_string(
        map,
        SystemdSettingsField::UnitNamespace,
        DEFAULT_SYSTEMD_UNIT_NAMESPACE,
    )?;
    let lock_root_dir = read_optional_string(
        map,
        SystemdSettingsField::LockRootDir,
        DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    )?;
    let unit_file_root_dir = read_optional_string(
        map,
        SystemdSettingsField::UnitFileRootDir,
        DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    )?;
    let allowed_privilege_scopes = read_optional_scope_set(
        map,
        SystemdSettingsField::AllowedPrivilegeScopes,
        LifecyclePrivilegeScope::UserPersistent,
        LifecyclePrivilegeScope::try_from_name,
    )?;
    let allowed_lock_scopes = read_optional_scope_set(
        map,
        SystemdSettingsField::AllowedLockScopes,
        LifecycleLockScope::UserPrincipalSingleInstance,
        LifecycleLockScope::try_from_name,
    )?;
    let default_restart_policy = match map.get(SystemdSettingsField::DefaultRestartPolicy.name()) {
        None => LifecycleRestartPolicy::OnFailure,
        Some(Value::String(text)) => LifecycleRestartPolicy::try_from_name(text)
            .map_err(SystemdLifecycleSettingsError::Declaration)?,
        Some(_) => {
            return Err(SystemdLifecycleSettingsError::InvalidFieldType {
                field: SystemdSettingsField::DefaultRestartPolicy,
                expected: SystemdSettingsValueKind::String,
            });
        }
    };
    let lock_lease_ttl_millis = read_optional_u64(
        map,
        SystemdSettingsField::LockLeaseTtlMillis,
        DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS,
    )?;
    let supervisor_deadline_millis = read_optional_u64(
        map,
        SystemdSettingsField::SupervisorDeadlineMillis,
        DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS,
    )?;
    let systemctl_shutdown_grace_millis = read_optional_u64(
        map,
        SystemdSettingsField::ShutdownGraceMillis,
        DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    )?;
    let max_retry_attempts = read_optional_u8(
        map,
        SystemdSettingsField::MaxRetryAttempts,
        DEFAULT_SYSTEMD_RETRY_ATTEMPTS,
    )?;
    let retry_base_backoff_millis =
        match map.get(SystemdSettingsField::RetryBaseBackoffMillis.name()) {
            Some(value) => Some(read_u64_value(
                value,
                SystemdSettingsField::RetryBaseBackoffMillis,
            )?),
            None if max_retry_attempts > 0 => Some(DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS),
            None => None,
        };
    let retry_max_backoff_millis = match map.get(SystemdSettingsField::RetryMaxBackoffMillis.name())
    {
        Some(value) => Some(read_u64_value(
            value,
            SystemdSettingsField::RetryMaxBackoffMillis,
        )?),
        None if max_retry_attempts > 0 => Some(DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS),
        None => None,
    };

    Ok(SystemdLifecycleSettingsConstructorParams {
        schema_version,
        unit_namespace,
        lock_root_dir,
        unit_file_root_dir,
        allowed_privilege_scopes,
        allowed_lock_scopes,
        default_restart_policy,
        lock_lease_ttl_millis,
        supervisor_deadline_millis,
        systemctl_shutdown_grace_millis,
        max_retry_attempts,
        retry_base_backoff_millis,
        retry_max_backoff_millis,
    })
}
