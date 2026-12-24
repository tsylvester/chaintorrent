//! Boundary payload narrowing and untrusted JSON envelope parsing for [`super::admit_settings_mutation`].

use std::collections::BTreeMap;

use serde_json::Value;

use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    SettingsCatalogueError, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::admit_mutation::refuse;
use super::interface_identifiers::{
    MAX_ADMISSION_SNAPSHOT_ENTRIES, MAX_RAW_ADMISSION_INPUT_BYTES,
    MAX_RAW_ADMISSION_INPUT_BYTES_U32, MAX_SETTING_KEY_BYTES_U32,
    SettingsAdmissionKeyClassification,
};
use super::interface_mutation::{
    ProposedSettingTarget, ProposedSettingUpdate, ProposedSettingsSnapshot,
    SettingsAdmissionPayload, SettingsAdmissionPolicyContext,
};
use super::interface_values_policies::{SettingValue, SettingValueJsonConstructorParams};

pub(super) enum NarrowedPayload {
    SingleUpdate(SettingIdentifier, SettingValue),
    FullSnapshot(BTreeMap<SettingIdentifier, SettingValue>),
}

fn resolve_target(
    target: ProposedSettingTarget,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<SettingIdentifier, SettingsCatalogueError> {
    match target {
        ProposedSettingTarget::Declared(setting) => Ok(setting),
        ProposedSettingTarget::ProtocolFixed(field) => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::ProtocolFixedOverride { field },
            None,
        )),
        ProposedSettingTarget::Forbidden(kind) => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting { kind },
            None,
        )),
        ProposedSettingTarget::SecretAttempt {
            material_kind,
            custody_class,
        } => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            None,
        )),
        ProposedSettingTarget::RawKey(raw_key) => classify_raw_key(&raw_key, policy, surface),
    }
}

fn classify_raw_key(
    raw_key: &str,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<SettingIdentifier, SettingsCatalogueError> {
    match SettingsAdmissionKeyClassification::classify(raw_key) {
        SettingsAdmissionKeyClassification::DeclaredSetting(setting) => Ok(setting),
        SettingsAdmissionKeyClassification::ProtocolFixedField(field) => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::ProtocolFixedOverride { field },
            None,
        )),
        SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting { kind },
            None,
        )),
        SettingsAdmissionKeyClassification::SecretKeyPattern {
            material_kind,
            custody_class,
            ..
        } => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            None,
        )),
        SettingsAdmissionKeyClassification::KeyCeilingExceeded { actual_bytes } => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes: MAX_SETTING_KEY_BYTES_U32,
            },
            None,
        )),
        SettingsAdmissionKeyClassification::UnknownKey => Err(refuse(
            policy,
            surface,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                setting: None,
            },
            None,
        )),
    }
}

fn parse_doc_err(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    kind: SettingsDocumentParseFailureKind,
) -> SettingsCatalogueError {
    refuse(
        policy,
        surface,
        setting,
        None,
        SettingsLocalRefusalCause::DocumentParseFailure { kind, setting },
        None,
    )
}

fn reject_secret_or_forbidden_envelope_keys(
    obj: &serde_json::Map<String, Value>,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<(), SettingsCatalogueError> {
    for key in obj.keys() {
        match SettingsAdmissionKeyClassification::classify(key) {
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                material_kind,
                custody_class,
                ..
            } => {
                return Err(refuse(
                    policy,
                    surface,
                    None,
                    None,
                    SettingsLocalRefusalCause::SecretMaterialRefused {
                        material_kind,
                        custody_class,
                    },
                    None,
                ));
            }
            SettingsAdmissionKeyClassification::ForbiddenSetting(kind) => {
                return Err(refuse(
                    policy,
                    surface,
                    None,
                    None,
                    SettingsLocalRefusalCause::ForbiddenSetting { kind },
                    None,
                ));
            }
            SettingsAdmissionKeyClassification::DeclaredSetting(_)
            | SettingsAdmissionKeyClassification::ProtocolFixedField(_)
            | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
            | SettingsAdmissionKeyClassification::UnknownKey => {}
        }
    }
    Ok(())
}

fn parse_untrusted_json_envelope(
    raw: &Value,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<NarrowedPayload, SettingsCatalogueError> {
    let Some(root) = raw.as_object() else {
        return Err(parse_doc_err(
            policy,
            surface,
            None,
            SettingsDocumentParseFailureKind::NonObjectRoot,
        ));
    };
    reject_secret_or_forbidden_envelope_keys(root, policy, surface)?;
    let Some(mode_val) = root.get("mode") else {
        return Err(parse_doc_err(
            policy,
            surface,
            None,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        ));
    };
    let Some(mode) = mode_val.as_str() else {
        return Err(parse_doc_err(
            policy,
            surface,
            None,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ));
    };

    if mode == "single_update" {
        if !root.contains_key("key") || !root.contains_key("value") {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::MissingRequiredField,
            ));
        }
        if root.len() != 3 {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
        let Some(key_str) = root.get("key").and_then(Value::as_str) else {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        };
        let setting = classify_raw_key(key_str, policy, surface)?;
        let Some(raw_value) = root.get("value") else {
            return Err(parse_doc_err(
                policy,
                surface,
                Some(setting),
                SettingsDocumentParseFailureKind::MissingRequiredField,
            ));
        };
        let value =
            SettingValue::try_new(SettingValueJsonConstructorParams { setting, raw_value })?;
        return Ok(NarrowedPayload::SingleUpdate(setting, value));
    }

    if mode == "full_snapshot" {
        if !root.contains_key("entries") {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::MissingRequiredField,
            ));
        }
        if root.len() != 2 {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
        let Some(entries_arr) = root.get("entries").and_then(Value::as_array) else {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        };
        if entries_arr.is_empty() {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::EmptyDocument,
            ));
        }
        if entries_arr.len() > MAX_ADMISSION_SNAPSHOT_ENTRIES {
            return Err(parse_doc_err(
                policy,
                surface,
                None,
                SettingsDocumentParseFailureKind::UnexpectedFieldType,
            ));
        }
        let mut entries = BTreeMap::new();
        for item in entries_arr {
            let Some(item_obj) = item.as_object() else {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            };
            reject_secret_or_forbidden_envelope_keys(item_obj, policy, surface)?;
            if !item_obj.contains_key("key") || !item_obj.contains_key("value") {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::MissingRequiredField,
                ));
            }
            if item_obj.len() != 2 {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            }
            let Some(key_str) = item_obj.get("key").and_then(Value::as_str) else {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ));
            };
            let setting = classify_raw_key(key_str, policy, surface)?;
            if entries.contains_key(&setting) {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    Some(setting),
                    SettingsDocumentParseFailureKind::DuplicateSettingKey,
                ));
            }
            let Some(raw_value) = item_obj.get("value") else {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    Some(setting),
                    SettingsDocumentParseFailureKind::MissingRequiredField,
                ));
            };
            let value =
                SettingValue::try_new(SettingValueJsonConstructorParams { setting, raw_value })?;
            entries.insert(setting, value);
        }
        return Ok(NarrowedPayload::FullSnapshot(entries));
    }

    Err(parse_doc_err(
        policy,
        surface,
        None,
        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
    ))
}

pub(super) fn narrow_payload(
    payload: SettingsAdmissionPayload,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<NarrowedPayload, SettingsCatalogueError> {
    match payload {
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate { target, value }) => {
            let setting = resolve_target(target, policy, surface)?;
            Ok(NarrowedPayload::SingleUpdate(setting, value))
        }
        SettingsAdmissionPayload::FullSnapshot(ProposedSettingsSnapshot {
            entries,
            extra_targets,
        }) => {
            for target in extra_targets {
                let _ = resolve_target(target, policy, surface)?;
            }
            if entries.is_empty() {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::EmptyDocument,
                ));
            }
            Ok(NarrowedPayload::FullSnapshot(entries))
        }
        SettingsAdmissionPayload::UntrustedBoundaryJson(raw) => {
            parse_untrusted_json_envelope(&raw, policy, surface)
        }
        SettingsAdmissionPayload::UntrustedBoundaryBytes(bytes) => {
            if bytes.is_empty() {
                return Err(parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::EmptyDocument,
                ));
            }
            if bytes.len() > MAX_RAW_ADMISSION_INPUT_BYTES {
                return Err(refuse(
                    policy,
                    surface,
                    None,
                    None,
                    SettingsLocalRefusalCause::DocumentCeilingExceeded {
                        actual_bytes: bytes.len(),
                        max_bytes: MAX_RAW_ADMISSION_INPUT_BYTES_U32,
                    },
                    None,
                ));
            }
            let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| {
                parse_doc_err(
                    policy,
                    surface,
                    None,
                    SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                )
            })?;
            parse_untrusted_json_envelope(&parsed, policy, surface)
        }
    }
}
