//! Secret-free V1 JSON encoding, fail-closed decoding, secret-bearing/forbidden row rejection, and UTF-8
//! char-boundary backup chunking over `PrincipalScopedMetadataRecordView::canonical_data_bytes` in [`super`].

use serde_json::{Map, Value, json};
use storage_port::declaration::{MAX_TABLE_RECORD_VALUE_BYTES, PrincipalScopedMetadataRecordView};

use crate::admission::{
    SettingValue, SettingValueJsonConstructorParams, SettingsAdmissionKeyClassification,
};
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};
use crate::document_codec::{
    MAX_SETTINGS_DOCUMENT_JSON_DEPTH, MAX_SETTINGS_DOCUMENT_SCAN_NODES,
    SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS, SettingsDocumentTimestamp,
    SettingsDocumentTimestampConstructorParams,
};
use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};

use super::interface::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceEventIdConstructorParams,
    ConsentTraceRecord, MAX_TABLE_RECORD_VALUE_BYTES_U32, SettingsStorageRecordVersion,
    StoredSettingRecord,
};

fn contains_url_authority_credentials(text: &str) -> bool {
    for scheme in ["https://", "http://"] {
        let mut cursor = text;
        while let Some(pos) = cursor.find(scheme) {
            let after_start = pos.saturating_add(scheme.len());
            let Some(after) = cursor.get(after_start..) else {
                break;
            };
            let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
            if let Some(authority) = after.get(..authority_end)
                && authority.contains('@')
            {
                return true;
            }
            cursor = after;
        }
    }
    false
}

fn scan_stored_json_for_secrets(root: &Value) -> Result<(), SettingsLocalRefusalCause> {
    let mut stack: Vec<(usize, &Value)> = vec![(0, root)];
    let mut visited: usize = 0;
    while let Some((depth, node)) = stack.pop() {
        visited = visited.saturating_add(1);
        if depth > MAX_SETTINGS_DOCUMENT_JSON_DEPTH || visited > MAX_SETTINGS_DOCUMENT_SCAN_NODES {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            });
        }
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                for marker in SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS {
                    if text.contains(marker) {
                        return Err(SettingsLocalRefusalCause::SecretMaterialRefused {
                            material_kind: None,
                            custody_class: None,
                        });
                    }
                }
                if contains_url_authority_credentials(text) {
                    return Err(SettingsLocalRefusalCause::SecretMaterialRefused {
                        material_kind: None,
                        custody_class: None,
                    });
                }
            }
            Value::Array(items) => {
                let next_depth = depth.saturating_add(1);
                for item in items {
                    stack.push((next_depth, item));
                }
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                for (key, val) in map {
                    match SettingsAdmissionKeyClassification::classify(key) {
                        SettingsAdmissionKeyClassification::SecretKeyPattern {
                            material_kind,
                            custody_class,
                            ..
                        } => {
                            return Err(SettingsLocalRefusalCause::SecretMaterialRefused {
                                material_kind,
                                custody_class,
                            });
                        }
                        SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
                            return Err(SettingsLocalRefusalCause::ForbiddenSetting { kind });
                        }
                        SettingsAdmissionKeyClassification::ProtocolFixedField(field) => {
                            return Err(SettingsLocalRefusalCause::ProtocolFixedOverride { field });
                        }
                        SettingsAdmissionKeyClassification::DeclaredSetting(_)
                        | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
                        | SettingsAdmissionKeyClassification::UnknownKey => {}
                    }
                    stack.push((next_depth, val));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn parse_stored_object(
    bytes: &[u8],
) -> Result<Map<String, Value>, SettingsLocalRefusalCause> {
    if bytes.is_empty() {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::EmptyDocument,
            setting: None,
        });
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
            setting: None,
        }
    })?;
    scan_stored_json_for_secrets(&value)?;
    match value {
        Value::Object(map) => Ok(map),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::NonObjectRoot,
                setting: None,
            })
        }
    }
}

pub(super) fn require_str<'a>(
    map: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, SettingsLocalRefusalCause> {
    let Some(val) = map.get(field) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    val.as_str()
        .ok_or(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        })
}

fn require_bool(map: &Map<String, Value>, field: &str) -> Result<bool, SettingsLocalRefusalCause> {
    let Some(val) = map.get(field) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    val.as_bool()
        .ok_or(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        })
}

pub(super) fn require_u64(
    map: &Map<String, Value>,
    field: &str,
) -> Result<u64, SettingsLocalRefusalCause> {
    let Some(val) = map.get(field) else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: None,
        });
    };
    val.as_u64()
        .ok_or(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        })
}

pub(super) fn serialize_bounded_row(value: &Value) -> Result<Vec<u8>, SettingsLocalRefusalCause> {
    scan_stored_json_for_secrets(value)?;
    let bytes =
        serde_json::to_vec(value).map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::SerializationFailed,
            setting: None,
        })?;
    if bytes.is_empty() {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::SerializationFailed,
            setting: None,
        });
    }
    if bytes.len() > MAX_TABLE_RECORD_VALUE_BYTES {
        return Err(SettingsLocalRefusalCause::DocumentCeilingExceeded {
            actual_bytes: bytes.len(),
            max_bytes: MAX_TABLE_RECORD_VALUE_BYTES_U32,
        });
    }
    Ok(bytes)
}

fn classify_setting_name(name: &str) -> Result<SettingIdentifier, SettingsLocalRefusalCause> {
    match SettingsAdmissionKeyClassification::classify(name) {
        SettingsAdmissionKeyClassification::DeclaredSetting(id) => Ok(id),
        SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
            Err(SettingsLocalRefusalCause::ForbiddenSetting { kind })
        }
        SettingsAdmissionKeyClassification::ProtocolFixedField(field) => {
            Err(SettingsLocalRefusalCause::ProtocolFixedOverride { field })
        }
        SettingsAdmissionKeyClassification::SecretKeyPattern {
            material_kind,
            custody_class,
            ..
        } => Err(SettingsLocalRefusalCause::SecretMaterialRefused {
            material_kind,
            custody_class,
        }),
        SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
        | SettingsAdmissionKeyClassification::UnknownKey => {
            Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                setting: None,
            })
        }
    }
}

fn narrow_setting_value_cause(
    setting: SettingIdentifier,
    raw_value: &Value,
) -> Result<SettingValue, SettingsLocalRefusalCause> {
    SettingValue::try_new(SettingValueJsonConstructorParams { setting, raw_value }).map_err(|err| {
        match err.into_parts().cause.classify_cause() {
            crate::error::SettingsClassifiedErrorCause::Local(local) => local,
            crate::error::SettingsClassifiedErrorCause::Storage { .. } => {
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: Some(setting),
                }
            }
        }
    })
}

pub(super) fn encode_stored_setting_row(
    record: &StoredSettingRecord,
) -> Result<Vec<u8>, SettingsLocalRefusalCause> {
    let effective_json = match record.effective_value.as_ref() {
        Some(val) => val.to_json_value(),
        None => Value::Null,
    };
    let payload = json!({
        "record_version": record.record_version.name(),
        "setting": record.setting.name(),
        "is_user_override": record.is_user_override,
        "last_changed_surface": record.last_changed_surface.name(),
        "updated_at_unix_millis": record.updated_at_unix_millis.unix_millis(),
        "value": effective_json,
    });
    serialize_bounded_row(&payload)
}

pub(super) fn decode_stored_setting_row(
    view: &PrincipalScopedMetadataRecordView,
) -> Result<StoredSettingRecord, SettingsLocalRefusalCause> {
    let map = parse_stored_object(&view.canonical_data_bytes)?;
    let version_str = require_str(&map, "record_version")?;
    let record_version =
        SettingsStorageRecordVersion::try_from_name(version_str).map_err(|_| {
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                setting: None,
            }
        })?;
    let setting_str = require_str(&map, "setting")?;
    let setting = classify_setting_name(setting_str)?;
    let is_user_override = require_bool(&map, "is_user_override")?;
    let surface_str = require_str(&map, "last_changed_surface")?;
    let last_changed_surface =
        SettingsSurfaceIdentifier::try_from_name(surface_str).map_err(|_| {
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                setting: Some(setting),
            }
        })?;
    let updated_raw = require_u64(&map, "updated_at_unix_millis")?;
    let updated_at_unix_millis =
        SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
            unix_millis: updated_raw,
        })
        .map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: Some(setting),
        })?;
    let Some(raw_val) = map.get("value") else {
        return Err(SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::MissingRequiredField,
            setting: Some(setting),
        });
    };
    let effective_value = if raw_val.is_null() {
        None
    } else {
        Some(narrow_setting_value_cause(setting, raw_val)?)
    };
    let entry = setting.catalogue_entry();
    Ok(StoredSettingRecord {
        setting,
        scope: entry.scope,
        apply_mode: entry.apply_mode,
        schema_version: view.record_schema_version,
        record_version,
        is_user_override,
        default_value: setting.default_value(),
        effective_value,
        last_changed_surface,
        last_changed_principal: view.acting_principal.clone(),
        updated_at_unix_millis,
    })
}

pub(super) fn encode_consent_trace_row(
    record: &ConsentTraceRecord,
) -> Result<Vec<u8>, SettingsLocalRefusalCause> {
    let payload = json!({
        "record_version": record.record_version.name(),
        "recorded_at_unix_millis": record.recorded_at_unix_millis.unix_millis(),
        "sequence": record.event_id.sequence(),
        "surface": record.surface.name(),
        "setting": record.setting.map(SettingIdentifier::name),
        "scope": record.scope.name(),
        "consent_item": record.consent_item.map(ConsentItemIdentifier::name),
        "old_value": record.old_value.as_ref().map(SettingValue::to_json_value),
        "new_value": record.new_value.as_ref().map(SettingValue::to_json_value),
        "operation": record.operation.name(),
        "shown": record.flags.shown,
        "acted": record.flags.acted,
    });
    serialize_bounded_row(&payload)
}

pub(super) fn decode_consent_trace_row(
    view: &PrincipalScopedMetadataRecordView,
) -> Result<ConsentTraceRecord, SettingsLocalRefusalCause> {
    let map = parse_stored_object(&view.canonical_data_bytes)?;
    let version_str = require_str(&map, "record_version")?;
    let record_version =
        SettingsStorageRecordVersion::try_from_name(version_str).map_err(|_| {
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                setting: None,
            }
        })?;
    let recorded_raw = require_u64(&map, "recorded_at_unix_millis")?;
    let recorded_at_unix_millis =
        SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
            unix_millis: recorded_raw,
        })
        .map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
            setting: None,
        })?;
    let sequence = require_u64(&map, "sequence")?;
    let event_id = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis,
        sequence,
    })
    .map_err(|_| SettingsLocalRefusalCause::DocumentParseFailure {
        kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
        setting: None,
    })?;
    let surface_str = require_str(&map, "surface")?;
    let surface = SettingsSurfaceIdentifier::try_from_name(surface_str).map_err(|_| {
        SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        }
    })?;
    let setting = match map.get("setting") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => Some(classify_setting_name(name)?),
        Some(_) => {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            });
        }
    };
    let scope_str = require_str(&map, "scope")?;
    let scope = SettingScopeIdentifier::try_from_name(scope_str).map_err(|_| {
        SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting,
        }
    })?;
    let consent_item = match map.get("consent_item") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => {
            Some(ConsentItemIdentifier::try_from_name(name).map_err(|_| {
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                    setting,
                }
            })?)
        }
        Some(_) => {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting,
            });
        }
    };
    let old_value = match (setting, map.get("old_value")) {
        (_, None | Some(Value::Null)) => None,
        (Some(id), Some(val)) => Some(narrow_setting_value_cause(id, val)?),
        (None, Some(_)) => {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            });
        }
    };
    let new_value = match (setting, map.get("new_value")) {
        (_, None | Some(Value::Null)) => None,
        (Some(id), Some(val)) => Some(narrow_setting_value_cause(id, val)?),
        (None, Some(_)) => {
            return Err(SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            });
        }
    };
    let op_str = require_str(&map, "operation")?;
    let operation = ConsentTraceOperationKind::try_from_name(op_str).map_err(|_| {
        SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting,
        }
    })?;
    let shown = require_bool(&map, "shown")?;
    let acted = require_bool(&map, "acted")?;

    Ok(ConsentTraceRecord {
        event_id,
        schema_version: view.record_schema_version,
        record_version,
        surface,
        principal: view.acting_principal.clone(),
        setting,
        scope,
        consent_item,
        old_value,
        new_value,
        operation,
        flags: ConsentDisclosureFlags { shown, acted },
        recorded_at_unix_millis,
    })
}
