//! Private validation and JSON-narrowing helpers backing [`super::WindowsServiceLifecycleSettings::try_new`] and [`super::admit_windows_service_lifecycle_settings`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleRestartPolicy, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS, DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    DEFAULT_WINDOWS_SERVICE_NAME_PREFIX, DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS,
    DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS, MAX_WINDOWS_LOCK_ROOT_BYTES,
    MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    MIN_WINDOWS_LOCK_ROOT_BYTES, MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
    MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, WindowsServiceLifecycleSettings,
    WindowsServiceLifecycleSettingsConstructorParams, WindowsServiceLifecycleSettingsError,
    WindowsServiceLifecycleSettingsReturn, WindowsServiceSettingsField,
    WindowsServiceSettingsSchemaVersion, WindowsServiceSettingsValueKind,
};

fn is_reserved_dos_device_stem(stem: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    RESERVED
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
}

fn is_valid_windows_lock_root_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < MIN_WINDOWS_LOCK_ROOT_BYTES || bytes.len() > MAX_WINDOWS_LOCK_ROOT_BYTES {
        return false;
    }
    let Some((&drive, rest)) = bytes.split_first() else {
        return false;
    };
    if !drive.is_ascii_uppercase() || !rest.starts_with(b":\\") {
        return false;
    }
    if bytes.last() == Some(&b'\\') {
        return false;
    }
    let Some(remainder) = path.get(3..) else {
        return false;
    };
    if remainder.is_empty() || remainder.contains("\\\\") {
        return false;
    }
    if !remainder
        .as_bytes()
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'\\' | b'-'))
    {
        return false;
    }
    for segment in remainder.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.ends_with('.') {
            return false;
        }
        let stem = segment.split('.').next().unwrap_or("");
        if is_reserved_dos_device_stem(stem) {
            return false;
        }
    }
    true
}

fn read_optional_string(
    map: &Map<String, Value>,
    field: WindowsServiceSettingsField,
    default: &str,
) -> Result<String, WindowsServiceLifecycleSettingsError> {
    match map.get(field.name()) {
        None => Ok(default.to_owned()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
            field,
            expected: WindowsServiceSettingsValueKind::String,
        }),
    }
}

fn read_u64_value(
    value: &Value,
    field: WindowsServiceSettingsField,
) -> Result<u64, WindowsServiceLifecycleSettingsError> {
    let Value::Number(number) = value else {
        return Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
            field,
            expected: WindowsServiceSettingsValueKind::UnsignedInteger,
        });
    };
    number
        .as_u64()
        .ok_or(WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange { field })
}

fn read_optional_u64(
    map: &Map<String, Value>,
    field: WindowsServiceSettingsField,
    default: u64,
) -> Result<u64, WindowsServiceLifecycleSettingsError> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => read_u64_value(value, field),
    }
}

fn read_optional_u8(
    map: &Map<String, Value>,
    field: WindowsServiceSettingsField,
    default: u8,
) -> Result<u8, WindowsServiceLifecycleSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default);
    };
    let narrowed = read_u64_value(value, field)?;
    u8::try_from(narrowed)
        .map_err(|_| WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange { field })
}

fn read_optional_lock_scope_set(
    map: &Map<String, Value>,
) -> Result<BTreeSet<LifecycleLockScope>, WindowsServiceLifecycleSettingsError> {
    let field = WindowsServiceSettingsField::AllowedLockScopes;
    let Some(raw) = map.get(field.name()) else {
        return Ok(BTreeSet::from([LifecycleLockScope::MachineSingleInstance]));
    };
    let Value::Array(items) = raw else {
        return Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
            field,
            expected: WindowsServiceSettingsValueKind::StringArray,
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Value::String(text) = item else {
            return Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
                field,
                expected: WindowsServiceSettingsValueKind::StringArray,
            });
        };
        let admitted = LifecycleLockScope::try_from_name(text)
            .map_err(WindowsServiceLifecycleSettingsError::Declaration)?;
        if !set.insert(admitted) {
            return Err(WindowsServiceLifecycleSettingsError::DuplicateListEntry { field });
        }
    }
    Ok(set)
}

pub(super) fn validate_constructor_params(
    params: WindowsServiceLifecycleSettingsConstructorParams,
) -> WindowsServiceLifecycleSettingsReturn {
    let service_name_prefix = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: params.service_name_prefix,
    })
    .map_err(WindowsServiceLifecycleSettingsError::Declaration)?;
    if service_name_prefix.as_str().len() > MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES {
        return Err(
            WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum {
                actual_bytes: service_name_prefix.as_str().len(),
                max_bytes: MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES,
            },
        );
    }
    if !is_valid_windows_lock_root_path(&params.lock_root_dir) {
        return Err(WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath);
    }
    if params.allowed_lock_scopes.is_empty() {
        return Err(WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes);
    }
    if !(MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS)
        .contains(&params.lock_lease_ttl_millis)
    {
        return Err(
            WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange {
                millis: params.lock_lease_ttl_millis,
                min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
                max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
            },
        );
    }
    if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
        .contains(&params.supervisor_deadline_millis)
    {
        return Err(
            WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange {
                millis: params.supervisor_deadline_millis,
                min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
                max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
            },
        );
    }
    if !(MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS..=MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS)
        .contains(&params.scm_shutdown_grace_millis)
    {
        return Err(
            WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange {
                millis: params.scm_shutdown_grace_millis,
                min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
                max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
            },
        );
    }
    if params.scm_shutdown_grace_millis > params.supervisor_deadline_millis {
        return Err(
            WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
                grace_millis: params.scm_shutdown_grace_millis,
                deadline_millis: params.supervisor_deadline_millis,
            },
        );
    }
    if params.max_retry_attempts > MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS {
        return Err(
            WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange {
                attempts: params.max_retry_attempts,
                max_attempts: MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
            },
        );
    }
    if params.max_retry_attempts == 0 {
        if params.retry_base_backoff_millis.is_some() || params.retry_max_backoff_millis.is_some() {
            return Err(WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries);
        }
    } else {
        let Some(base_millis) = params.retry_base_backoff_millis else {
            return Err(
                WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries {
                    field: WindowsServiceSettingsField::RetryBaseBackoffMillis,
                },
            );
        };
        let Some(max_millis) = params.retry_max_backoff_millis else {
            return Err(
                WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries {
                    field: WindowsServiceSettingsField::RetryMaxBackoffMillis,
                },
            );
        };
        if !(MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)
            .contains(&base_millis)
        {
            return Err(
                WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange {
                    millis: base_millis,
                    min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                },
            );
        }
        if !(MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS)
            .contains(&max_millis)
        {
            return Err(
                WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange {
                    millis: max_millis,
                    min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
                },
            );
        }
        if max_millis < base_millis {
            return Err(
                WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
                    base_millis,
                    max_millis,
                },
            );
        }
        if max_millis > params.supervisor_deadline_millis {
            return Err(
                WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
                    max_backoff_millis: max_millis,
                    deadline_millis: params.supervisor_deadline_millis,
                },
            );
        }
    }

    Ok(WindowsServiceLifecycleSettings {
        schema_version: params.schema_version,
        service_name_prefix,
        lock_root_dir: params.lock_root_dir,
        allowed_lock_scopes: params.allowed_lock_scopes,
        default_restart_policy: params.default_restart_policy,
        lock_lease_ttl_millis: params.lock_lease_ttl_millis,
        supervisor_deadline_millis: params.supervisor_deadline_millis,
        scm_shutdown_grace_millis: params.scm_shutdown_grace_millis,
        max_retry_attempts: params.max_retry_attempts,
        retry_base_backoff_millis: params.retry_base_backoff_millis,
        retry_max_backoff_millis: params.retry_max_backoff_millis,
    })
}

pub(super) fn decode_json_object(
    map: &Map<String, Value>,
) -> Result<WindowsServiceLifecycleSettingsConstructorParams, WindowsServiceLifecycleSettingsError>
{
    for key in map.keys() {
        WindowsServiceSettingsField::try_from_name(key)?;
    }

    let Some(raw_schema_version) = map.get(WindowsServiceSettingsField::SchemaVersion.name())
    else {
        return Err(WindowsServiceLifecycleSettingsError::MissingRequiredField {
            field: WindowsServiceSettingsField::SchemaVersion,
        });
    };
    let Value::String(schema_version_str) = raw_schema_version else {
        return Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
            field: WindowsServiceSettingsField::SchemaVersion,
            expected: WindowsServiceSettingsValueKind::String,
        });
    };
    let schema_version = WindowsServiceSettingsSchemaVersion::try_from_name(schema_version_str)?;

    let service_name_prefix = read_optional_string(
        map,
        WindowsServiceSettingsField::ServiceNamePrefix,
        DEFAULT_WINDOWS_SERVICE_NAME_PREFIX,
    )?;
    let lock_root_dir = read_optional_string(
        map,
        WindowsServiceSettingsField::LockRootDir,
        DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    )?;
    let allowed_lock_scopes = read_optional_lock_scope_set(map)?;
    let default_restart_policy =
        match map.get(WindowsServiceSettingsField::DefaultRestartPolicy.name()) {
            None => LifecycleRestartPolicy::OnFailure,
            Some(Value::String(text)) => LifecycleRestartPolicy::try_from_name(text)
                .map_err(WindowsServiceLifecycleSettingsError::Declaration)?,
            Some(_) => {
                return Err(WindowsServiceLifecycleSettingsError::InvalidFieldType {
                    field: WindowsServiceSettingsField::DefaultRestartPolicy,
                    expected: WindowsServiceSettingsValueKind::String,
                });
            }
        };
    let lock_lease_ttl_millis = read_optional_u64(
        map,
        WindowsServiceSettingsField::LockLeaseTtlMillis,
        DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS,
    )?;
    let supervisor_deadline_millis = read_optional_u64(
        map,
        WindowsServiceSettingsField::SupervisorDeadlineMillis,
        DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS,
    )?;
    let scm_shutdown_grace_millis = read_optional_u64(
        map,
        WindowsServiceSettingsField::ShutdownGraceMillis,
        DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    )?;
    let max_retry_attempts = read_optional_u8(
        map,
        WindowsServiceSettingsField::MaxRetryAttempts,
        DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    )?;
    let retry_base_backoff_millis = match map
        .get(WindowsServiceSettingsField::RetryBaseBackoffMillis.name())
    {
        Some(value) => Some(read_u64_value(
            value,
            WindowsServiceSettingsField::RetryBaseBackoffMillis,
        )?),
        None if max_retry_attempts > 0 => Some(DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS),
        None => None,
    };
    let retry_max_backoff_millis = match map
        .get(WindowsServiceSettingsField::RetryMaxBackoffMillis.name())
    {
        Some(value) => Some(read_u64_value(
            value,
            WindowsServiceSettingsField::RetryMaxBackoffMillis,
        )?),
        None if max_retry_attempts > 0 => Some(DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS),
        None => None,
    };

    Ok(WindowsServiceLifecycleSettingsConstructorParams {
        schema_version,
        service_name_prefix,
        lock_root_dir,
        allowed_lock_scopes,
        default_restart_policy,
        lock_lease_ttl_millis,
        supervisor_deadline_millis,
        scm_shutdown_grace_millis,
        max_retry_attempts,
        retry_base_backoff_millis,
        retry_max_backoff_millis,
    })
}
