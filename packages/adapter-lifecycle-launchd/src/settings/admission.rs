//! Pre-fold untrusted JSON value and raw-byte settings admission for [`super`].

use std::io;

use serde_json::{Map, Value};

use super::interface::{
    AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams,
    AdmitLaunchdSettingsBytesReturn, AdmitLaunchdSettingsValueDeps,
    AdmitLaunchdSettingsValueParams, AdmitLaunchdSettingsValueReturn,
    DEFAULT_LAUNCHD_DOMAIN_TARGET, DEFAULT_LAUNCHD_LABEL_NAMESPACE,
    DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS, DEFAULT_LAUNCHD_LOCK_ROOT, DEFAULT_LAUNCHD_PLIST_ROOT,
    DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE, DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS, DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS,
    DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION, DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    LaunchdDomainTarget, LaunchdLifecycleSettings, LaunchdRetryBackoffMode, LaunchdSettingField,
    LaunchdSettingsError, LaunchdSettingsSchemaVersion, MAX_LAUNCHD_LABEL_NAMESPACE_BYTES,
    MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS, MAX_LAUNCHD_RETRY_BACKOFF_MILLIS,
    MAX_LAUNCHD_RETRY_MAX_ATTEMPTS, MAX_LAUNCHD_ROOT_PATH_BYTES,
    MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES, MAX_LAUNCHD_SETTINGS_JSON_DEPTH,
    MAX_LAUNCHD_SETTINGS_OBJECT_KEYS, MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS,
    MIN_LAUNCHD_LABEL_NAMESPACE_BYTES, MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS,
    MIN_LAUNCHD_RETRY_BACKOFF_MILLIS, MIN_LAUNCHD_ROOT_PATH_BYTES,
    MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS, ValidatedLaunchdSettingsFields,
};

struct BoundedByteCounter {
    written: usize,
    max_bytes: usize,
}

impl io::Write for BoundedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        self.written = next;
        if next > self.max_bytes {
            return Err(io::Error::other("serialized JSON exceeded byte ceiling"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_iterative_depth(root: &Value) -> Result<(), LaunchdSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_LAUNCHD_SETTINGS_JSON_DEPTH {
            return Err(LaunchdSettingsError::DocumentExceedsMaximumDepth {
                actual_depth: depth,
                max_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH,
            });
        }
        match node {
            Value::Object(map) => {
                let child_depth = depth.saturating_add(1);
                for val in map.values() {
                    if child_depth > MAX_LAUNCHD_SETTINGS_JSON_DEPTH {
                        return Err(LaunchdSettingsError::DocumentExceedsMaximumDepth {
                            actual_depth: child_depth,
                            max_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH,
                        });
                    }
                    stack.push((val, child_depth));
                }
            }
            Value::Array(items) => {
                let child_depth = depth.saturating_add(1);
                for item in items {
                    if child_depth > MAX_LAUNCHD_SETTINGS_JSON_DEPTH {
                        return Err(LaunchdSettingsError::DocumentExceedsMaximumDepth {
                            actual_depth: child_depth,
                            max_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH,
                        });
                    }
                    stack.push((item, child_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

fn check_serialized_byte_ceiling(payload: &Value) -> Result<(), LaunchdSettingsError> {
    let mut counter = BoundedByteCounter {
        written: 0,
        max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
    };
    if serde_json::to_writer(&mut counter, payload).is_err() {
        if counter.written > MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES {
            return Err(LaunchdSettingsError::DocumentExceedsMaximumBytes {
                actual_bytes: counter.written,
                max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
            });
        }
        return Err(LaunchdSettingsError::MalformedJsonDocument);
    }
    Ok(())
}

fn optional_str_field(
    map: &Map<String, Value>,
    field: LaunchdSettingField,
) -> Result<Option<&str>, LaunchdSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(Some)
            .ok_or(LaunchdSettingsError::InvalidFieldType { field }),
    }
}

fn optional_u64_field(
    map: &Map<String, Value>,
    field: LaunchdSettingField,
) -> Result<Option<u64>, LaunchdSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or(LaunchdSettingsError::InvalidFieldType { field }),
    }
}

fn is_valid_label_namespace(ns: &str) -> bool {
    let bytes = ns.as_bytes();
    if !(MIN_LAUNCHD_LABEL_NAMESPACE_BYTES..=MAX_LAUNCHD_LABEL_NAMESPACE_BYTES)
        .contains(&bytes.len())
    {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return false;
    }
    if !bytes.contains(&b'.') {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    !(ns.contains("..") || ns.contains(".-") || ns.contains("-."))
}

fn is_valid_canonical_posix_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    if !(MIN_LAUNCHD_ROOT_PATH_BYTES..=MAX_LAUNCHD_ROOT_PATH_BYTES).contains(&bytes.len()) {
        return false;
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || b < 0x20 || b == 0x7F || b == b'\\')
    {
        return false;
    }
    if path.contains("//") {
        return false;
    }
    for segment in path.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn roots_coincide_or_nest(plist_root: &str, lock_root: &str) -> bool {
    if plist_root == lock_root {
        return true;
    }
    if lock_root
        .strip_prefix(plist_root)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    plist_root
        .strip_prefix(lock_root)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Admits an untrusted `serde_json::Value` configuration document into validated [`LaunchdLifecycleSettings`].
///
/// Enforces iterative depth, serialized byte length, root-object structure, closed keys, strict
/// per-field JSON typing, reverse-DNS label namespace syntax, canonical non-coinciding POSIX
/// plist/lock roots, and coherent deadline, lease, and retry-backoff bounds.
pub fn admit_launchd_settings_value(
    _deps: &AdmitLaunchdSettingsValueDeps,
    _params: AdmitLaunchdSettingsValueParams,
    payload: Value,
) -> AdmitLaunchdSettingsValueReturn {
    check_iterative_depth(&payload)?;
    check_serialized_byte_ceiling(&payload)?;

    let Value::Object(map) = payload else {
        return Err(LaunchdSettingsError::RootDocumentNotObject);
    };
    if map.len() > MAX_LAUNCHD_SETTINGS_OBJECT_KEYS {
        return Err(LaunchdSettingsError::DocumentExceedsMaximumKeys {
            actual_keys: map.len(),
            max_keys: MAX_LAUNCHD_SETTINGS_OBJECT_KEYS,
        });
    }
    for key in map.keys() {
        if LaunchdSettingField::try_from_name(key).is_err() {
            return Err(LaunchdSettingsError::UnknownSettingKey { key: key.clone() });
        }
    }

    let schema_version = match optional_str_field(&map, LaunchdSettingField::SchemaVersion)? {
        Some(raw) => LaunchdSettingsSchemaVersion::try_from_name(raw)?,
        None => DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION,
    };
    let domain_target = match optional_str_field(&map, LaunchdSettingField::DomainTarget)? {
        Some(raw) => LaunchdDomainTarget::try_from_name(raw)?,
        None => DEFAULT_LAUNCHD_DOMAIN_TARGET,
    };
    let label_namespace = match optional_str_field(&map, LaunchdSettingField::LabelNamespace)? {
        Some(raw) => raw.to_owned(),
        None => DEFAULT_LAUNCHD_LABEL_NAMESPACE.to_owned(),
    };
    if !is_valid_label_namespace(&label_namespace) {
        return Err(LaunchdSettingsError::InvalidLabelNamespace {
            byte_length: label_namespace.len(),
        });
    }

    let plist_root = match optional_str_field(&map, LaunchdSettingField::PlistRoot)? {
        Some(raw) => raw.to_owned(),
        None => DEFAULT_LAUNCHD_PLIST_ROOT.to_owned(),
    };
    if !is_valid_canonical_posix_root(&plist_root) {
        return Err(LaunchdSettingsError::InvalidPlistRoot {
            byte_length: plist_root.len(),
        });
    }

    let lock_root = match optional_str_field(&map, LaunchdSettingField::LockRoot)? {
        Some(raw) => raw.to_owned(),
        None => DEFAULT_LAUNCHD_LOCK_ROOT.to_owned(),
    };
    if !is_valid_canonical_posix_root(&lock_root) {
        return Err(LaunchdSettingsError::InvalidLockRoot {
            byte_length: lock_root.len(),
        });
    }
    if roots_coincide_or_nest(&plist_root, &lock_root) {
        return Err(LaunchdSettingsError::CoincidingPlistAndLockRoots);
    }

    let supervisor_deadline_millis =
        optional_u64_field(&map, LaunchdSettingField::SupervisorDeadlineMillis)?
            .unwrap_or(DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS);
    if !(MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS..=MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS)
        .contains(&supervisor_deadline_millis)
    {
        return Err(LaunchdSettingsError::SupervisorDeadlineOutOfBounds {
            supervisor_deadline_millis,
        });
    }

    let lock_lease_ttl_millis = optional_u64_field(&map, LaunchdSettingField::LockLeaseTtlMillis)?
        .unwrap_or(DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS);
    if !(MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS..=MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS)
        .contains(&lock_lease_ttl_millis)
    {
        return Err(LaunchdSettingsError::LockLeaseTtlOutOfBounds {
            lock_lease_ttl_millis,
        });
    }

    let retry_backoff_mode = match optional_str_field(&map, LaunchdSettingField::RetryBackoffMode)?
    {
        Some(raw) => LaunchdRetryBackoffMode::try_from_name(raw)?,
        None => DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE,
    };

    let retry_max_attempts = match optional_u64_field(&map, LaunchdSettingField::RetryMaxAttempts)?
    {
        Some(raw_attempts) => {
            if raw_attempts > u64::from(MAX_LAUNCHD_RETRY_MAX_ATTEMPTS) {
                return Err(LaunchdSettingsError::RetryMaxAttemptsOutOfBounds {
                    retry_max_attempts: raw_attempts,
                });
            }
            u32::try_from(raw_attempts).map_err(|_| {
                LaunchdSettingsError::RetryMaxAttemptsOutOfBounds {
                    retry_max_attempts: raw_attempts,
                }
            })?
        }
        None => match retry_backoff_mode {
            LaunchdRetryBackoffMode::BoundedExponential => DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS,
            LaunchdRetryBackoffMode::Disabled => 0,
        },
    };

    match (retry_backoff_mode, retry_max_attempts) {
        (LaunchdRetryBackoffMode::Disabled, attempts @ 1..) => {
            return Err(LaunchdSettingsError::InconsistentRetryModeAndAttempts {
                mode: retry_backoff_mode,
                retry_max_attempts: attempts,
            });
        }
        (LaunchdRetryBackoffMode::BoundedExponential, 0) => {
            return Err(LaunchdSettingsError::InconsistentRetryModeAndAttempts {
                mode: retry_backoff_mode,
                retry_max_attempts: 0,
            });
        }
        (LaunchdRetryBackoffMode::Disabled, 0)
        | (LaunchdRetryBackoffMode::BoundedExponential, 1..) => {}
    }

    let retry_initial_backoff_millis =
        optional_u64_field(&map, LaunchdSettingField::RetryInitialBackoffMillis)?
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS);
    if !(MIN_LAUNCHD_RETRY_BACKOFF_MILLIS..=MAX_LAUNCHD_RETRY_BACKOFF_MILLIS)
        .contains(&retry_initial_backoff_millis)
    {
        return Err(LaunchdSettingsError::RetryBackoffOutOfBounds {
            field: LaunchdSettingField::RetryInitialBackoffMillis,
            backoff_millis: retry_initial_backoff_millis,
        });
    }

    let retry_max_backoff_millis =
        optional_u64_field(&map, LaunchdSettingField::RetryMaxBackoffMillis)?
            .unwrap_or(DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS);
    if !(MIN_LAUNCHD_RETRY_BACKOFF_MILLIS..=MAX_LAUNCHD_RETRY_BACKOFF_MILLIS)
        .contains(&retry_max_backoff_millis)
    {
        return Err(LaunchdSettingsError::RetryBackoffOutOfBounds {
            field: LaunchdSettingField::RetryMaxBackoffMillis,
            backoff_millis: retry_max_backoff_millis,
        });
    }

    if retry_initial_backoff_millis > retry_max_backoff_millis {
        return Err(LaunchdSettingsError::InvertedRetryBackoffBounds {
            initial_backoff_millis: retry_initial_backoff_millis,
            max_backoff_millis: retry_max_backoff_millis,
        });
    }

    if retry_max_backoff_millis > supervisor_deadline_millis {
        return Err(
            LaunchdSettingsError::RetryBackoffExceedsSupervisorDeadline {
                max_backoff_millis: retry_max_backoff_millis,
                supervisor_deadline_millis,
            },
        );
    }

    Ok(LaunchdLifecycleSettings::from_validated(
        ValidatedLaunchdSettingsFields {
            schema_version,
            domain_target,
            label_namespace,
            plist_root,
            lock_root,
            supervisor_deadline_millis,
            lock_lease_ttl_millis,
            retry_backoff_mode,
            retry_max_attempts,
            retry_initial_backoff_millis,
            retry_max_backoff_millis,
        },
    ))
}

/// Admits untrusted raw UTF-8 JSON bytes into validated [`LaunchdLifecycleSettings`].
///
/// Enforces [`MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES`] strictly before calling `serde_json::from_slice`,
/// maps invalid UTF-8 or malformed JSON syntax to [`LaunchdSettingsError::MalformedJsonDocument`],
/// and delegates parsed values to [`admit_launchd_settings_value`].
pub fn admit_launchd_settings_bytes(
    _deps: &AdmitLaunchdSettingsBytesDeps,
    _params: AdmitLaunchdSettingsBytesParams,
    payload: &[u8],
) -> AdmitLaunchdSettingsBytesReturn {
    if payload.len() > MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES {
        return Err(LaunchdSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: payload.len(),
            max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES,
        });
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|_| LaunchdSettingsError::MalformedJsonDocument)?;
    admit_launchd_settings_value(
        &AdmitLaunchdSettingsValueDeps {},
        AdmitLaunchdSettingsValueParams {},
        value,
    )
}
