//! Bounded untrusted JSON admission helpers narrowing raw bytes and `serde_json::Value` documents into [`super::LinuxSecretServiceSettings`].

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MIN_HOLDER_SCOPE_PRINCIPALS, WrappingKeyWidthClass,
};
use serde_json::{Map, Value};

use super::interface::{
    AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
    AdmitLinuxSecretServiceSettingsReturn, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_COLLECTION_LABEL,
    DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_MILLIS, LinuxSecretServiceBackendMode, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParams, LinuxSecretServiceSettingsError,
    LinuxSecretServiceSettingsField, LinuxSecretServiceSettingsSchemaVersion,
    MAX_MAX_RETRY_ATTEMPTS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MIN_MAX_RETRY_ATTEMPTS,
};

/// Validates and narrows an untrusted raw JSON byte slice into [`LinuxSecretServiceSettings`].
pub fn admit_linux_secret_service_settings_bytes(
    deps: &AdmitLinuxSecretServiceSettingsDeps,
    params: AdmitLinuxSecretServiceSettingsParams,
    payload: &[u8],
) -> AdmitLinuxSecretServiceSettingsReturn {
    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(
            LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
                actual_byte_length: payload.len(),
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    let parsed: Value = serde_json::from_slice(payload).map_err(|err| {
        LinuxSecretServiceSettingsError::InvalidJsonSyntax {
            line: err.line(),
            column: err.column(),
        }
    })?;
    admit_linux_secret_service_settings(deps, params, parsed)
}

/// Validates and narrows an untrusted pre-parsed `serde_json::Value` document into [`LinuxSecretServiceSettings`].
pub fn admit_linux_secret_service_settings(
    _deps: &AdmitLinuxSecretServiceSettingsDeps,
    _params: AdmitLinuxSecretServiceSettingsParams,
    payload: Value,
) -> AdmitLinuxSecretServiceSettingsReturn {
    check_json_ceilings(&payload)?;
    let Value::Object(map) = payload else {
        return Err(LinuxSecretServiceSettingsError::RootMustBeJsonObject);
    };
    for key in map.keys() {
        if LinuxSecretServiceSettingsField::try_from_name(key).is_none() {
            return Err(LinuxSecretServiceSettingsError::UnknownSettingField {
                field_name_byte_length: key.len(),
            });
        }
    }
    let schema_version = decode_schema_version(&map)?;
    let keystore_namespace = decode_optional_string(
        &map,
        LinuxSecretServiceSettingsField::KeystoreNamespace,
        DEFAULT_KEYSTORE_NAMESPACE,
    )?;
    let collection_label = decode_optional_string(
        &map,
        LinuxSecretServiceSettingsField::CollectionLabel,
        DEFAULT_COLLECTION_LABEL,
    )?;
    let backend_mode = decode_backend_mode(&map)?;
    let max_authorized_principals = match decode_optional_u64(
        &map,
        LinuxSecretServiceSettingsField::MaxAuthorizedPrincipals,
    )? {
        Some(raw) => usize::try_from(raw).map_err(|_| {
            LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
                actual: raw,
                min: MIN_HOLDER_SCOPE_PRINCIPALS,
                max: MAX_HOLDER_SCOPE_PRINCIPALS,
            }
        })?,
        None => DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
    };
    let call_deadline_millis =
        decode_optional_u64(&map, LinuxSecretServiceSettingsField::CallDeadlineMillis)?
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS);
    let max_retry_attempts =
        match decode_optional_u64(&map, LinuxSecretServiceSettingsField::MaxRetryAttempts)? {
            Some(raw) => u8::try_from(raw).map_err(|_| {
                LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange {
                    actual: raw,
                    min: MIN_MAX_RETRY_ATTEMPTS,
                    max: MAX_MAX_RETRY_ATTEMPTS,
                }
            })?,
            None => DEFAULT_MAX_RETRY_ATTEMPTS,
        };
    let retry_backoff_millis =
        decode_optional_u64(&map, LinuxSecretServiceSettingsField::RetryBackoffMillis)?
            .unwrap_or(DEFAULT_RETRY_BACKOFF_MILLIS);
    let accepted_wrapping_key_widths = decode_accepted_widths(&map)?;

    LinuxSecretServiceSettings::try_new(LinuxSecretServiceSettingsConstructorParams {
        schema_version,
        keystore_namespace,
        collection_label,
        backend_mode,
        max_authorized_principals,
        call_deadline_millis,
        max_retry_attempts,
        retry_backoff_millis,
        accepted_wrapping_key_widths,
    })
}

fn accumulate_json_bytes(
    current: usize,
    added: usize,
) -> Result<usize, LinuxSecretServiceSettingsError> {
    let next = current.checked_add(added).ok_or(
        LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
            actual_byte_length: usize::MAX,
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        },
    )?;
    if next > MAX_SETTINGS_JSON_BYTES {
        return Err(
            LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
                actual_byte_length: next,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    Ok(next)
}

fn check_json_ceilings(root: &Value) -> Result<(), LinuxSecretServiceSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    let mut visited_nodes: usize = 1;
    let mut content_bytes: usize = 0;
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                content_bytes = accumulate_json_bytes(content_bytes, text.len())?;
            }
            Value::Array(items) => {
                let next_depth = depth.checked_add(1).ok_or(
                    LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for item in items {
                    visited_nodes = visited_nodes.checked_add(1).ok_or(
                        LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
                            max_nodes: MAX_SETTINGS_JSON_NODES,
                        },
                    )?;
                    if visited_nodes > MAX_SETTINGS_JSON_NODES {
                        return Err(
                            LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
                                max_nodes: MAX_SETTINGS_JSON_NODES,
                            },
                        );
                    }
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let next_depth = depth.checked_add(1).ok_or(
                    LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for (key, entry_value) in map {
                    visited_nodes = visited_nodes.checked_add(1).ok_or(
                        LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
                            max_nodes: MAX_SETTINGS_JSON_NODES,
                        },
                    )?;
                    if visited_nodes > MAX_SETTINGS_JSON_NODES {
                        return Err(
                            LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
                                max_nodes: MAX_SETTINGS_JSON_NODES,
                            },
                        );
                    }
                    content_bytes = accumulate_json_bytes(content_bytes, key.len())?;
                    stack.push((entry_value, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn decode_schema_version(
    map: &Map<String, Value>,
) -> Result<LinuxSecretServiceSettingsSchemaVersion, LinuxSecretServiceSettingsError> {
    let field = LinuxSecretServiceSettingsField::SchemaVersion;
    let Some(value) = map.get(field.name()) else {
        return Err(LinuxSecretServiceSettingsError::MissingRequiredField { field });
    };
    match value {
        Value::String(raw) => LinuxSecretServiceSettingsSchemaVersion::try_from_name(raw)
            .ok_or(LinuxSecretServiceSettingsError::UnsupportedSchemaVersion),
        Value::Number(num) => {
            let Some(raw) = num.as_u64() else {
                return Err(LinuxSecretServiceSettingsError::InvalidFieldType { field });
            };
            u16::try_from(raw)
                .ok()
                .and_then(LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code)
                .ok_or(LinuxSecretServiceSettingsError::UnsupportedSchemaVersion)
        }
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
            Err(LinuxSecretServiceSettingsError::InvalidFieldType { field })
        }
    }
}

fn decode_backend_mode(
    map: &Map<String, Value>,
) -> Result<LinuxSecretServiceBackendMode, LinuxSecretServiceSettingsError> {
    let field = LinuxSecretServiceSettingsField::BackendMode;
    let Some(value) = map.get(field.name()) else {
        return Ok(LinuxSecretServiceBackendMode::DbusSecretService);
    };
    match value {
        Value::String(raw) => LinuxSecretServiceBackendMode::try_from_name(raw)
            .ok_or(LinuxSecretServiceSettingsError::UnsupportedBackendMode),
        Value::Number(num) => {
            let Some(raw) = num.as_u64() else {
                return Err(LinuxSecretServiceSettingsError::InvalidFieldType { field });
            };
            u8::try_from(raw)
                .ok()
                .and_then(LinuxSecretServiceBackendMode::try_from_wire_code)
                .ok_or(LinuxSecretServiceSettingsError::UnsupportedBackendMode)
        }
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
            Err(LinuxSecretServiceSettingsError::InvalidFieldType { field })
        }
    }
}

fn decode_optional_string(
    map: &Map<String, Value>,
    field: LinuxSecretServiceSettingsField,
    default_value: &str,
) -> Result<String, LinuxSecretServiceSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default_value.to_owned());
    };
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(LinuxSecretServiceSettingsError::InvalidFieldType { field })
        }
    }
}

fn decode_optional_u64(
    map: &Map<String, Value>,
    field: LinuxSecretServiceSettingsField,
) -> Result<Option<u64>, LinuxSecretServiceSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    match value {
        Value::Number(num) => num
            .as_u64()
            .map(Some)
            .ok_or(LinuxSecretServiceSettingsError::InvalidFieldType { field }),
        Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(LinuxSecretServiceSettingsError::InvalidFieldType { field })
        }
    }
}

fn decode_accepted_widths(
    map: &Map<String, Value>,
) -> Result<BTreeSet<WrappingKeyWidthClass>, LinuxSecretServiceSettingsError> {
    let field = LinuxSecretServiceSettingsField::AcceptedWrappingKeyWidths;
    let Some(value) = map.get(field.name()) else {
        return Ok(WrappingKeyWidthClass::ALL.into_iter().collect());
    };
    let Value::Array(items) = value else {
        return Err(LinuxSecretServiceSettingsError::InvalidFieldType { field });
    };
    if items.is_empty() {
        return Err(LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths);
    }
    let mut widths = BTreeSet::new();
    for (element_index, item) in items.iter().enumerate() {
        let Value::String(raw) = item else {
            return Err(LinuxSecretServiceSettingsError::InvalidFieldType { field });
        };
        let Some(width) = WrappingKeyWidthClass::ALL
            .into_iter()
            .find(|candidate| candidate.name() == raw.as_str())
        else {
            return Err(
                LinuxSecretServiceSettingsError::UnsupportedWrappingKeyWidth { element_index },
            );
        };
        if !widths.insert(width) {
            return Err(LinuxSecretServiceSettingsError::DuplicateWrappingKeyWidth { width });
        }
    }
    Ok(widths)
}
