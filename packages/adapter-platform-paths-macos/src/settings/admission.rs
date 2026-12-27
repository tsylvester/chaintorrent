//! Private JSON structural ceiling checks and field narrowing helpers backing [`super::admit_macos_platform_paths_settings`].

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    PlatformPathsCallBoundsConstructorParams, PlatformPathsTransientFailureClass, StoreRootKind,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
    DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS, MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    MacosCallBoundsKey, MacosPlatformPathsSettingsError,
};

/// Enforces pre-decode JSON depth, total node, per-object key, string byte, and array length ceilings iteratively (`XA-01`).
pub(super) fn check_json_structural_ceilings(
    root: &Value,
) -> Result<(), MacosPlatformPathsSettingsError> {
    let mut stack: Vec<(usize, &Value)> = vec![(1_usize, root)];
    let mut node_count: usize = 0;
    while let Some((depth, value)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(
                MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                    max_allowed: MAX_SETTINGS_JSON_DEPTH,
                },
            );
        }
        node_count = node_count.checked_add(1).ok_or(
            MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            },
        )?;
        if node_count > MAX_SETTINGS_JSON_NODES {
            return Err(
                MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                    max_allowed: MAX_SETTINGS_JSON_NODES,
                },
            );
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                if text.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                    return Err(
                        MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                            actual_bytes: text.len(),
                            max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                        },
                    );
                }
            }
            Value::Array(items) => {
                if items.len() > MAX_SETTINGS_JSON_ARRAY_LEN {
                    return Err(
                        MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                            actual_len: items.len(),
                            max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
                        },
                    );
                }
                let child_depth = depth.checked_add(1).ok_or(
                    MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                        max_allowed: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for item in items {
                    stack.push((child_depth, item));
                }
            }
            Value::Object(map) => {
                if map.len() > MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
                    return Err(MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
                        actual_keys: map.len(),
                        max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
                    });
                }
                let child_depth = depth.checked_add(1).ok_or(
                    MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                        max_allowed: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for (key, child) in map {
                    if key.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                        return Err(
                            MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                                actual_bytes: key.len(),
                                max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                            },
                        );
                    }
                    stack.push((child_depth, child));
                }
            }
        }
    }
    Ok(())
}

/// Narrows an optional `call_bounds` JSON object into [`PlatformPathsCallBoundsConstructorParams`] applying declared macOS defaults.
pub(super) fn decode_call_bounds(
    maybe_obj: Option<&Map<String, Value>>,
) -> Result<PlatformPathsCallBoundsConstructorParams, MacosPlatformPathsSettingsError> {
    let mut deadline_millis: Option<u64> = None;
    let mut max_retry_attempts: Option<u8> = None;
    let mut retry_base_backoff_millis: Option<u64> = None;
    let mut retryable_transient_failures: Option<BTreeSet<PlatformPathsTransientFailureClass>> =
        None;

    if let Some(obj) = maybe_obj {
        for (raw_key, val) in obj {
            let key = MacosCallBoundsKey::try_from_name(raw_key)
                .map_err(|_| MacosPlatformPathsSettingsError::UnknownCallBoundsKey)?;
            match key {
                MacosCallBoundsKey::DeadlineMillis => {
                    let parsed = val.as_u64().ok_or(
                        MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key },
                    )?;
                    deadline_millis = Some(parsed);
                }
                MacosCallBoundsKey::MaxRetryAttempts => {
                    let parsed = val.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or(
                        MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key },
                    )?;
                    max_retry_attempts = Some(parsed);
                }
                MacosCallBoundsKey::RetryBaseBackoffMillis => {
                    let parsed = val.as_u64().ok_or(
                        MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key },
                    )?;
                    retry_base_backoff_millis = Some(parsed);
                }
                MacosCallBoundsKey::RetryableTransientFailures => {
                    let items = val.as_array().ok_or(
                        MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key },
                    )?;
                    let mut set = BTreeSet::new();
                    for item in items {
                        let name = item.as_str().ok_or(
                            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key },
                        )?;
                        let class = PlatformPathsTransientFailureClass::try_from_name(name)
                            .map_err(|_| {
                                MacosPlatformPathsSettingsError::UnknownTransientFailureClassName
                            })?;
                        if !set.insert(class) {
                            return Err(
                                MacosPlatformPathsSettingsError::DuplicateTransientFailureClass {
                                    failure_class: class,
                                },
                            );
                        }
                    }
                    retryable_transient_failures = Some(set);
                }
            }
        }
    }

    let resolved_retries = max_retry_attempts.unwrap_or(DEFAULT_MACOS_MAX_RETRY_ATTEMPTS);
    let default_backoff = if resolved_retries == 0 {
        0_u64
    } else {
        DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS
    };
    let default_classes = if resolved_retries == 0 {
        BTreeSet::new()
    } else {
        PlatformPathsTransientFailureClass::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    };

    Ok(PlatformPathsCallBoundsConstructorParams {
        deadline_millis: deadline_millis.unwrap_or(DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS),
        max_retry_attempts: resolved_retries,
        retry_base_backoff_millis: retry_base_backoff_millis.unwrap_or(default_backoff),
        retryable_transient_failures: retryable_transient_failures.unwrap_or(default_classes),
    })
}

/// Narrows an optional `store_root_overrides` JSON object into a raw `StoreRootKind -> String` map.
pub(super) fn decode_store_root_overrides(
    maybe_obj: Option<&Map<String, Value>>,
) -> Result<BTreeMap<StoreRootKind, String>, MacosPlatformPathsSettingsError> {
    let mut overrides = BTreeMap::new();
    if let Some(obj) = maybe_obj {
        for (raw_key, val) in obj {
            let store_root = StoreRootKind::try_from_name(raw_key)
                .map_err(|_| MacosPlatformPathsSettingsError::UnknownStoreRootKey)?;
            let raw_path = val.as_str().ok_or(
                MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { store_root },
            )?;
            overrides.insert(store_root, raw_path.to_owned());
        }
    }
    Ok(overrides)
}
