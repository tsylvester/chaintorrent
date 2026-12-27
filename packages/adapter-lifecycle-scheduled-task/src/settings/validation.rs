//! Bounded iterative JSON pre-parse validation and field admission helpers for [`super`].

use lifecycle_port::declaration::{
    LifecycleUnitName, LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_DEADLINE_MILLIS,
};
use serde_json::Value;

use super::interface::{
    DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_RETRY_BACKOFF_MILLIS, DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX,
    DEFAULT_SCHEDULED_TASK_NAME, DEFAULT_SUPERVISOR_DEADLINE_MILLIS, MAX_LOCK_ROOT_BYTES,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_OBJECT_KEYS,
    MAX_TASK_FOLDER_PREFIX_BYTES, MIN_LOCK_ROOT_BYTES, MIN_RETRY_BACKOFF_MILLIS,
    MIN_TASK_FOLDER_PREFIX_BYTES, ScheduledTaskFolderPrefix,
    ScheduledTaskFolderPrefixConstructorParams, ScheduledTaskLifecycleSettings,
    ScheduledTaskLockRoot, ScheduledTaskLockRootConstructorParams,
    ScheduledTaskSettingsAdmissionReturn, ScheduledTaskSettingsError, ScheduledTaskSettingsField,
    ScheduledTaskSettingsSchemaVersion,
};

pub(super) fn validate_task_folder_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    if !(MIN_TASK_FOLDER_PREFIX_BYTES..=MAX_TASK_FOLDER_PREFIX_BYTES).contains(&bytes.len()) {
        return false;
    }
    if bytes.first() != Some(&b'\\') || bytes.last() == Some(&b'\\') {
        return false;
    }
    if prefix.contains("\\\\") || prefix.contains("..") {
        return false;
    }
    let Some(remainder) = prefix.strip_prefix('\\') else {
        return false;
    };
    for segment in remainder.split('\\') {
        if segment.is_empty() {
            return false;
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    true
}

pub(super) fn validate_lock_root(root: &str) -> bool {
    let bytes = root.as_bytes();
    if !(MIN_LOCK_ROOT_BYTES..=MAX_LOCK_ROOT_BYTES).contains(&bytes.len()) {
        return false;
    }
    let has_drive_prefix = bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'\\');
    if !has_drive_prefix {
        return false;
    }
    let Some(remainder) = root.get(3..) else {
        return false;
    };
    if remainder.is_empty() || remainder.ends_with('\\') {
        return false;
    }
    for segment in remainder.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        let has_disallowed = segment.bytes().any(|byte| {
            byte < 0x20
                || byte == 0x7F
                || matches!(byte, b'/' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|')
        });
        if has_disallowed {
            return false;
        }
    }
    true
}

fn json_escaped_str_len(text: &str) -> usize {
    let mut total: usize = 2;
    for ch in text.chars() {
        let added = match ch {
            '"' | '\\' | '\u{0008}' | '\u{000C}' | '\n' | '\r' | '\t' => 2,
            c if u32::from(c) < 0x20 => 6,
            c => c.len_utf8(),
        };
        total = total.saturating_add(added);
    }
    total
}

fn add_serialized_bytes(
    actual_bytes: &mut usize,
    delta: usize,
) -> Result<(), ScheduledTaskSettingsError> {
    *actual_bytes = actual_bytes.saturating_add(delta);
    if *actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(ScheduledTaskSettingsError::DocumentExceedsMaxBytes {
            actual_bytes: *actual_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }
    Ok(())
}

fn check_json_document_bounds(payload: &Value) -> Result<(), ScheduledTaskSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(payload, 1)];
    let mut actual_nodes: usize = 0;
    let mut actual_bytes: usize = 0;

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(ScheduledTaskSettingsError::DocumentExceedsMaxDepth {
                actual_depth: depth,
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        actual_nodes = actual_nodes.saturating_add(1);
        if actual_nodes > MAX_SETTINGS_JSON_NODES {
            return Err(ScheduledTaskSettingsError::DocumentExceedsMaxNodes {
                actual_nodes,
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        }

        match node {
            Value::Null => add_serialized_bytes(&mut actual_bytes, 4)?,
            Value::Bool(true) => add_serialized_bytes(&mut actual_bytes, 4)?,
            Value::Bool(false) => add_serialized_bytes(&mut actual_bytes, 5)?,
            Value::Number(num) => add_serialized_bytes(&mut actual_bytes, num.to_string().len())?,
            Value::String(text) => {
                add_serialized_bytes(&mut actual_bytes, json_escaped_str_len(text))?;
            }
            Value::Array(items) => {
                let framing = 2_usize.saturating_add(items.len().saturating_sub(1));
                add_serialized_bytes(&mut actual_bytes, framing)?;
                let child_depth = depth.saturating_add(1);
                for item in items.iter().rev() {
                    stack.push((item, child_depth));
                }
            }
            Value::Object(map) => {
                let framing = 2_usize.saturating_add(map.len().saturating_sub(1));
                add_serialized_bytes(&mut actual_bytes, framing)?;
                let child_depth = depth.saturating_add(1);
                for (key, value) in map.iter().rev() {
                    actual_nodes = actual_nodes.saturating_add(1);
                    if actual_nodes > MAX_SETTINGS_JSON_NODES {
                        return Err(ScheduledTaskSettingsError::DocumentExceedsMaxNodes {
                            actual_nodes,
                            max_nodes: MAX_SETTINGS_JSON_NODES,
                        });
                    }
                    let key_bytes = json_escaped_str_len(key).saturating_add(1);
                    add_serialized_bytes(&mut actual_bytes, key_bytes)?;
                    stack.push((value, child_depth));
                }
            }
        }
    }

    Ok(())
}

fn require_string_field(
    map: &serde_json::Map<String, Value>,
    field: ScheduledTaskSettingsField,
) -> Result<&str, ScheduledTaskSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Err(ScheduledTaskSettingsError::MissingRequiredField { field });
    };
    value
        .as_str()
        .ok_or(ScheduledTaskSettingsError::InvalidFieldType { field })
}

fn optional_string_field<'a>(
    map: &'a serde_json::Map<String, Value>,
    field: ScheduledTaskSettingsField,
    default_value: &'a str,
) -> Result<&'a str, ScheduledTaskSettingsError> {
    match map.get(field.name()) {
        None => Ok(default_value),
        Some(value) => value
            .as_str()
            .ok_or(ScheduledTaskSettingsError::InvalidFieldType { field }),
    }
}

fn optional_u64_field(
    map: &serde_json::Map<String, Value>,
    field: ScheduledTaskSettingsField,
    default_value: u64,
) -> Result<u64, ScheduledTaskSettingsError> {
    match map.get(field.name()) {
        None => Ok(default_value),
        Some(value) => value
            .as_u64()
            .ok_or(ScheduledTaskSettingsError::InvalidFieldType { field }),
    }
}

pub(super) fn admit_document(payload: Value) -> ScheduledTaskSettingsAdmissionReturn {
    check_json_document_bounds(&payload)?;

    let Value::Object(map) = payload else {
        return Err(ScheduledTaskSettingsError::DocumentNotObject);
    };

    if map.len() > MAX_SETTINGS_OBJECT_KEYS {
        return Err(ScheduledTaskSettingsError::ObjectExceedsMaxKeys {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        });
    }

    for key in map.keys() {
        if ScheduledTaskSettingsField::try_from_name(key).is_err() {
            return Err(ScheduledTaskSettingsError::UnknownField { field: key.clone() });
        }
    }

    let schema_version_str = require_string_field(&map, ScheduledTaskSettingsField::SchemaVersion)?;
    let lock_root_str = require_string_field(&map, ScheduledTaskSettingsField::LockRoot)?;
    let schema_version = ScheduledTaskSettingsSchemaVersion::try_from_name(schema_version_str)?;

    let task_name_str = optional_string_field(
        &map,
        ScheduledTaskSettingsField::TaskName,
        DEFAULT_SCHEDULED_TASK_NAME,
    )?;
    let task_name = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: task_name_str.to_owned(),
    })
    .map_err(ScheduledTaskSettingsError::InvalidTaskName)?;

    let folder_prefix_str = optional_string_field(
        &map,
        ScheduledTaskSettingsField::TaskFolderPrefix,
        DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX,
    )?;
    let task_folder_prefix =
        ScheduledTaskFolderPrefix::try_new(ScheduledTaskFolderPrefixConstructorParams {
            prefix: folder_prefix_str.to_owned(),
        })?;

    let lock_root = ScheduledTaskLockRoot::try_new(ScheduledTaskLockRootConstructorParams {
        root: lock_root_str.to_owned(),
    })?;

    let supervisor_deadline_millis = optional_u64_field(
        &map,
        ScheduledTaskSettingsField::SupervisorDeadlineMillis,
        DEFAULT_SUPERVISOR_DEADLINE_MILLIS,
    )?;
    if !(MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS)
        .contains(&supervisor_deadline_millis)
    {
        return Err(ScheduledTaskSettingsError::SupervisorDeadlineOutOfBounds {
            supervisor_deadline_millis,
            min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
        });
    }

    let raw_retry_attempts = optional_u64_field(
        &map,
        ScheduledTaskSettingsField::MaxRetryAttempts,
        u64::from(DEFAULT_MAX_RETRY_ATTEMPTS),
    )?;
    if raw_retry_attempts > u64::from(MAX_RETRY_ATTEMPTS) {
        return Err(ScheduledTaskSettingsError::RetryAttemptsOutOfBounds {
            max_retry_attempts: raw_retry_attempts,
            max_allowed: MAX_RETRY_ATTEMPTS,
        });
    }
    let max_retry_attempts = u32::try_from(raw_retry_attempts).map_err(|_| {
        ScheduledTaskSettingsError::RetryAttemptsOutOfBounds {
            max_retry_attempts: raw_retry_attempts,
            max_allowed: MAX_RETRY_ATTEMPTS,
        }
    })?;

    let initial_retry_backoff_millis = optional_u64_field(
        &map,
        ScheduledTaskSettingsField::InitialRetryBackoffMillis,
        DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS,
    )?;
    if !(MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS)
        .contains(&initial_retry_backoff_millis)
    {
        return Err(ScheduledTaskSettingsError::RetryBackoffOutOfBounds {
            field: ScheduledTaskSettingsField::InitialRetryBackoffMillis,
            backoff_millis: initial_retry_backoff_millis,
            min_millis: MIN_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_MILLIS,
        });
    }

    let max_retry_backoff_millis = optional_u64_field(
        &map,
        ScheduledTaskSettingsField::MaxRetryBackoffMillis,
        DEFAULT_MAX_RETRY_BACKOFF_MILLIS,
    )?;
    if !(MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS).contains(&max_retry_backoff_millis) {
        return Err(ScheduledTaskSettingsError::RetryBackoffOutOfBounds {
            field: ScheduledTaskSettingsField::MaxRetryBackoffMillis,
            backoff_millis: max_retry_backoff_millis,
            min_millis: MIN_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_MILLIS,
        });
    }

    if max_retry_backoff_millis < initial_retry_backoff_millis {
        return Err(ScheduledTaskSettingsError::BackoffRangeInverted {
            initial_retry_backoff_millis,
            max_retry_backoff_millis,
        });
    }

    if max_retry_backoff_millis > supervisor_deadline_millis {
        return Err(
            ScheduledTaskSettingsError::BackoffExceedsSupervisorDeadline {
                max_retry_backoff_millis,
                supervisor_deadline_millis,
            },
        );
    }

    Ok(ScheduledTaskLifecycleSettings {
        schema_version,
        task_name,
        task_folder_prefix,
        lock_root,
        supervisor_deadline_millis,
        max_retry_attempts,
        initial_retry_backoff_millis,
        max_retry_backoff_millis,
    })
}
