//! Pre-fold JSON and raw-byte settings admission enforcing structural ceilings, closed-key narrowing, and declared Windows operational defaults for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    PlatformPathsCallBoundsConstructorParams, PlatformPathsTransientFailureClass, StoreRootKind,
};
use serde_json::{Map, Value};

use super::interface::{
    AdmitWindowsPlatformPathsSettingsBytesDeps, AdmitWindowsPlatformPathsSettingsBytesParams,
    AdmitWindowsPlatformPathsSettingsDeps, AdmitWindowsPlatformPathsSettingsParams,
    DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_WINDOWS_MAX_PATH_BYTES,
    DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS, DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsCallBoundsKey,
    WindowsPlatformPathsSettings, WindowsPlatformPathsSettingsConstructorParams,
    WindowsPlatformPathsSettingsError, WindowsPlatformPathsSettingsReturn,
    WindowsSettingsTopLevelKey,
};

fn walk_json_ceilings(
    value: &Value,
    depth: usize,
    node_count: &mut usize,
) -> Result<(), WindowsPlatformPathsSettingsError> {
    if depth > MAX_SETTINGS_JSON_DEPTH {
        return Err(
            WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                max_allowed: MAX_SETTINGS_JSON_DEPTH,
            },
        );
    }
    let next_count = node_count.checked_add(1).ok_or(
        WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
            max_allowed: MAX_SETTINGS_JSON_NODES,
        },
    )?;
    if next_count > MAX_SETTINGS_JSON_NODES {
        return Err(
            WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            },
        );
    }
    *node_count = next_count;

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(text) => {
            if text.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                return Err(
                    WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                        actual_bytes: text.len(),
                        max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                    },
                );
            }
            Ok(())
        }
        Value::Array(items) => {
            if items.len() > MAX_SETTINGS_JSON_ARRAY_LEN {
                return Err(
                    WindowsPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                        actual_len: items.len(),
                        max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
                    },
                );
            }
            let child_depth = depth.checked_add(1).ok_or(
                WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                    max_allowed: MAX_SETTINGS_JSON_DEPTH,
                },
            )?;
            for item in items {
                walk_json_ceilings(item, child_depth, node_count)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.len() > MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
                return Err(
                    WindowsPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
                        actual_keys: map.len(),
                        max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
                    },
                );
            }
            let child_depth = depth.checked_add(1).ok_or(
                WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                    max_allowed: MAX_SETTINGS_JSON_DEPTH,
                },
            )?;
            for (key, child) in map {
                if key.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                    return Err(
                        WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                            actual_bytes: key.len(),
                            max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                        },
                    );
                }
                walk_json_ceilings(child, child_depth, node_count)?;
            }
            Ok(())
        }
    }
}

fn decode_u16_field(
    value: &Value,
    key: WindowsSettingsTopLevelKey,
) -> Result<u16, WindowsPlatformPathsSettingsError> {
    value
        .as_u64()
        .and_then(|raw| u16::try_from(raw).ok())
        .ok_or(WindowsPlatformPathsSettingsError::InvalidFieldType { key })
}

fn decode_call_bounds(
    maybe_map: Option<&Map<String, Value>>,
) -> Result<PlatformPathsCallBoundsConstructorParams, WindowsPlatformPathsSettingsError> {
    let mut deadline_millis: Option<u64> = None;
    let mut max_retry_attempts: Option<u8> = None;
    let mut retry_base_backoff_millis: Option<u64> = None;
    let mut retryable_transient_failures: Option<BTreeSet<PlatformPathsTransientFailureClass>> =
        None;

    if let Some(map) = maybe_map {
        for (raw_key, raw_value) in map {
            let typed_key = WindowsCallBoundsKey::try_from_name(raw_key)
                .map_err(|_| WindowsPlatformPathsSettingsError::UnknownCallBoundsKey)?;
            match typed_key {
                WindowsCallBoundsKey::DeadlineMillis => {
                    let parsed = raw_value.as_u64().ok_or(
                        WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                            key: WindowsCallBoundsKey::DeadlineMillis,
                        },
                    )?;
                    deadline_millis = Some(parsed);
                }
                WindowsCallBoundsKey::MaxRetryAttempts => {
                    let parsed = raw_value
                        .as_u64()
                        .and_then(|raw| u8::try_from(raw).ok())
                        .ok_or(
                            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                                key: WindowsCallBoundsKey::MaxRetryAttempts,
                            },
                        )?;
                    max_retry_attempts = Some(parsed);
                }
                WindowsCallBoundsKey::RetryBaseBackoffMillis => {
                    let parsed = raw_value.as_u64().ok_or(
                        WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                            key: WindowsCallBoundsKey::RetryBaseBackoffMillis,
                        },
                    )?;
                    retry_base_backoff_millis = Some(parsed);
                }
                WindowsCallBoundsKey::RetryableTransientFailures => {
                    let items = raw_value.as_array().ok_or(
                        WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                            key: WindowsCallBoundsKey::RetryableTransientFailures,
                        },
                    )?;
                    let mut set = BTreeSet::new();
                    for item in items {
                        let name = item.as_str().ok_or(
                            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                                key: WindowsCallBoundsKey::RetryableTransientFailures,
                            },
                        )?;
                        let failure_class = PlatformPathsTransientFailureClass::try_from_name(name)
                            .map_err(|_| {
                                WindowsPlatformPathsSettingsError::UnknownTransientFailureClassName
                            })?;
                        if !set.insert(failure_class) {
                            return Err(
                                WindowsPlatformPathsSettingsError::DuplicateTransientFailureClass {
                                    failure_class,
                                },
                            );
                        }
                    }
                    retryable_transient_failures = Some(set);
                }
            }
        }
    }

    let resolved_retries = max_retry_attempts.unwrap_or(DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS);
    let resolved_backoff = match retry_base_backoff_millis {
        Some(explicit) => explicit,
        None if resolved_retries == 0 => 0,
        None => DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS,
    };
    let resolved_failures = match retryable_transient_failures {
        Some(explicit) => explicit,
        None if resolved_retries == 0 => BTreeSet::new(),
        None => PlatformPathsTransientFailureClass::ALL
            .into_iter()
            .collect(),
    };

    Ok(PlatformPathsCallBoundsConstructorParams {
        deadline_millis: deadline_millis.unwrap_or(DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS),
        max_retry_attempts: resolved_retries,
        retry_base_backoff_millis: resolved_backoff,
        retryable_transient_failures: resolved_failures,
    })
}

fn decode_store_root_overrides(
    maybe_map: Option<&Map<String, Value>>,
) -> Result<BTreeMap<StoreRootKind, String>, WindowsPlatformPathsSettingsError> {
    let mut overrides = BTreeMap::new();
    if let Some(map) = maybe_map {
        for (raw_key, raw_value) in map {
            let store_root = StoreRootKind::try_from_name(raw_key)
                .map_err(|_| WindowsPlatformPathsSettingsError::UnknownStoreRootKey)?;
            let raw_path = raw_value.as_str().ok_or(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { store_root },
            )?;
            overrides.insert(store_root, raw_path.to_owned());
        }
    }
    Ok(overrides)
}

/// Admits a parsed untrusted JSON configuration document into validated [`WindowsPlatformPathsSettings`] (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
pub fn admit_windows_platform_paths_settings(
    _deps: &AdmitWindowsPlatformPathsSettingsDeps,
    _params: AdmitWindowsPlatformPathsSettingsParams,
    payload: Value,
) -> WindowsPlatformPathsSettingsReturn {
    let mut node_count = 0_usize;
    walk_json_ceilings(&payload, 1, &mut node_count)?;

    let root = payload
        .as_object()
        .ok_or(WindowsPlatformPathsSettingsError::RootDocumentMustBeObject)?;

    let mut schema_version_val: Option<&Value> = None;
    let mut max_path_bytes_val: Option<&Value> = None;
    let mut call_bounds_val: Option<&Value> = None;
    let mut store_root_overrides_val: Option<&Value> = None;

    for (raw_key, raw_value) in root {
        let typed_key = WindowsSettingsTopLevelKey::try_from_name(raw_key)
            .map_err(|_| WindowsPlatformPathsSettingsError::UnknownTopLevelKey)?;
        match typed_key {
            WindowsSettingsTopLevelKey::SchemaVersion => schema_version_val = Some(raw_value),
            WindowsSettingsTopLevelKey::MaxPathBytes => max_path_bytes_val = Some(raw_value),
            WindowsSettingsTopLevelKey::CallBounds => call_bounds_val = Some(raw_value),
            WindowsSettingsTopLevelKey::StoreRootOverrides => {
                store_root_overrides_val = Some(raw_value);
            }
        }
    }

    let schema_version_raw =
        schema_version_val.ok_or(WindowsPlatformPathsSettingsError::MissingSchemaVersion)?;
    let schema_version = decode_u16_field(
        schema_version_raw,
        WindowsSettingsTopLevelKey::SchemaVersion,
    )?;
    if schema_version != WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
        return Err(
            WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version,
                supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            },
        );
    }

    let max_path_bytes = match max_path_bytes_val {
        Some(value) => decode_u16_field(value, WindowsSettingsTopLevelKey::MaxPathBytes)?,
        None => DEFAULT_WINDOWS_MAX_PATH_BYTES,
    };

    let call_bounds_map = match call_bounds_val {
        Some(value) => Some(value.as_object().ok_or(
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::CallBounds,
            },
        )?),
        None => None,
    };
    let call_bounds = decode_call_bounds(call_bounds_map)?;

    let overrides_map = match store_root_overrides_val {
        Some(value) => Some(value.as_object().ok_or(
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::StoreRootOverrides,
            },
        )?),
        None => None,
    };
    let store_root_overrides = decode_store_root_overrides(overrides_map)?;

    WindowsPlatformPathsSettings::try_new(WindowsPlatformPathsSettingsConstructorParams {
        schema_version,
        max_path_bytes,
        call_bounds,
        store_root_overrides,
    })
}

/// Enforces [`MAX_SETTINGS_JSON_BYTES`] prior to JSON parsing, refuses invalid UTF-8 or JSON syntax, and delegates to [`admit_windows_platform_paths_settings`] (`XA-01`).
pub fn admit_windows_platform_paths_settings_bytes(
    _deps: &AdmitWindowsPlatformPathsSettingsBytesDeps,
    _params: AdmitWindowsPlatformPathsSettingsBytesParams,
    payload: &[u8],
) -> WindowsPlatformPathsSettingsReturn {
    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(
            WindowsPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: payload.len(),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    let document: Value = serde_json::from_slice(payload)
        .map_err(|_| WindowsPlatformPathsSettingsError::InvalidJsonSyntax)?;
    admit_windows_platform_paths_settings(
        &AdmitWindowsPlatformPathsSettingsDeps {},
        AdmitWindowsPlatformPathsSettingsParams {},
        document,
    )
}
