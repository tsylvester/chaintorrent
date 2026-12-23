//! Private untrusted JSON intake narrowing and bounded numeric conversion helpers for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodyPurpose, DeviceCustodyRole,
};

use super::interface::{
    AdmitAes256GcmAtRestSettingsPayload, Aes256GcmAtRestSettingsError,
    Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    Aes256GcmAtRestSettingsSchemaVersion, DeclarationNameParseFn, DuplicateMemberErrorFn,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
    NarrowedClosedSetReturn, NarrowedOptionalU64Return,
};

fn check_identifier_text_len(
    field: Option<Aes256GcmAtRestSettingsField>,
    candidate: &str,
) -> Result<(), Aes256GcmAtRestSettingsError> {
    if candidate.len() > MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES {
        tracing::warn!(
            member = AtRestCipherIdentifier::Aes256Gcm.name(),
            setting = field.map(Aes256GcmAtRestSettingsField::name),
            actual_bytes = candidate.len(),
            max_bytes = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            "refused AES-256-GCM settings identifier text exceeding byte ceiling"
        );
        return Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field,
            actual_bytes: candidate.len(),
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        });
    }
    Ok(())
}

fn narrow_closed_string_set<T: Ord + Copy>(
    field: Aes256GcmAtRestSettingsField,
    value: &serde_json::Value,
    max_len: usize,
    parse_fn: DeclarationNameParseFn<T>,
    duplicate_err: DuplicateMemberErrorFn<T>,
) -> NarrowedClosedSetReturn<T> {
    let serde_json::Value::Array(items) = value else {
        return Err(Aes256GcmAtRestSettingsError::WrongFieldType {
            field,
            expected_type: Aes256GcmAtRestSettingsJsonType::StringArray,
        });
    };
    if items.len() > max_len {
        tracing::warn!(
            member = AtRestCipherIdentifier::Aes256Gcm.name(),
            setting = field.name(),
            actual_len = items.len(),
            max_len,
            "refused AES-256-GCM settings array exceeding closed-set cardinality"
        );
        return Err(Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
            field,
            actual_len: items.len(),
            max_len,
        });
    }
    let mut set = BTreeSet::new();
    for item in items {
        let serde_json::Value::String(text) = item else {
            return Err(Aes256GcmAtRestSettingsError::WrongFieldType {
                field,
                expected_type: Aes256GcmAtRestSettingsJsonType::StringArray,
            });
        };
        check_identifier_text_len(Some(field), text)?;
        let member = parse_fn(text).map_err(|source| {
            Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal { field, source }
        })?;
        if !set.insert(member) {
            return Err(duplicate_err(member));
        }
    }
    Ok(set)
}

fn narrow_optional_u64(
    map: &serde_json::Map<String, serde_json::Value>,
    field: Aes256GcmAtRestSettingsField,
) -> NarrowedOptionalU64Return {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(number) = value.as_u64() else {
        return Err(Aes256GcmAtRestSettingsError::WrongFieldType {
            field,
            expected_type: Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
        });
    };
    Ok(Some(number))
}

pub(super) fn narrow_settings_payload(
    payload: serde_json::Value,
) -> Result<AdmitAes256GcmAtRestSettingsPayload, Aes256GcmAtRestSettingsError> {
    let serde_json::Value::Object(map) = payload else {
        return Err(Aes256GcmAtRestSettingsError::RootNotJsonObject);
    };
    if map.len() > MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS {
        tracing::warn!(
            member = AtRestCipherIdentifier::Aes256Gcm.name(),
            actual_keys = map.len(),
            max_keys = MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
            "refused AES-256-GCM settings object exceeding top-level key ceiling"
        );
        return Err(Aes256GcmAtRestSettingsError::TooManySettingKeys {
            actual_keys: map.len(),
            max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
        });
    }
    for key in map.keys() {
        check_identifier_text_len(None, key)?;
        if Aes256GcmAtRestSettingsField::try_from_name(key).is_err() {
            return Err(Aes256GcmAtRestSettingsError::UnknownSettingKey {
                unrecognized_key: key.clone(),
            });
        }
    }

    let schema_value = map
        .get(Aes256GcmAtRestSettingsField::SchemaVersion.name())
        .ok_or(Aes256GcmAtRestSettingsError::MissingRequiredField {
            field: Aes256GcmAtRestSettingsField::SchemaVersion,
        })?;
    let serde_json::Value::String(schema_text) = schema_value else {
        return Err(Aes256GcmAtRestSettingsError::WrongFieldType {
            field: Aes256GcmAtRestSettingsField::SchemaVersion,
            expected_type: Aes256GcmAtRestSettingsJsonType::String,
        });
    };
    check_identifier_text_len(
        Some(Aes256GcmAtRestSettingsField::SchemaVersion),
        schema_text,
    )?;
    let schema_version = Aes256GcmAtRestSettingsSchemaVersion::try_from_name(schema_text)?;

    let purposes_value = map
        .get(Aes256GcmAtRestSettingsField::AllowedPurposes.name())
        .ok_or(Aes256GcmAtRestSettingsError::MissingRequiredField {
            field: Aes256GcmAtRestSettingsField::AllowedPurposes,
        })?;
    let allowed_purposes = narrow_closed_string_set(
        Aes256GcmAtRestSettingsField::AllowedPurposes,
        purposes_value,
        AtRestCustodyPurpose::ALL.len(),
        AtRestCustodyPurpose::try_from_name,
        |purpose| Aes256GcmAtRestSettingsError::DuplicatePurpose { purpose },
    )?;

    let allowed_device_roles =
        match map.get(Aes256GcmAtRestSettingsField::AllowedDeviceRoles.name()) {
            Some(value) => Some(narrow_closed_string_set(
                Aes256GcmAtRestSettingsField::AllowedDeviceRoles,
                value,
                DeviceCustodyRole::ALL.len(),
                DeviceCustodyRole::try_from_name,
                |role| Aes256GcmAtRestSettingsError::DuplicateDeviceRole { role },
            )?),
            None => None,
        };

    let allowed_operations = match map.get(Aes256GcmAtRestSettingsField::AllowedOperations.name()) {
        Some(value) => Some(narrow_closed_string_set(
            Aes256GcmAtRestSettingsField::AllowedOperations,
            value,
            AtRestCipherOperation::ALL.len(),
            AtRestCipherOperation::try_from_name,
            |operation| Aes256GcmAtRestSettingsError::DuplicateOperation { operation },
        )?),
        None => None,
    };

    let call_deadline_millis =
        narrow_optional_u64(&map, Aes256GcmAtRestSettingsField::CallDeadlineMillis)?;
    let max_plaintext_bytes =
        narrow_optional_u64(&map, Aes256GcmAtRestSettingsField::MaxPlaintextBytes)?;
    let max_managed_key_slots =
        narrow_optional_u64(&map, Aes256GcmAtRestSettingsField::MaxManagedKeySlots)?;

    Ok(AdmitAes256GcmAtRestSettingsPayload {
        schema_version,
        allowed_purposes,
        allowed_device_roles,
        allowed_operations,
        call_deadline_millis,
        max_plaintext_bytes,
        max_managed_key_slots,
    })
}

pub(super) fn checked_usize_in_bounds(actual: u64, min: usize, max: usize) -> Option<usize> {
    let min_u64 = u64::try_from(min).ok()?;
    let max_u64 = u64::try_from(max).ok()?;
    if actual < min_u64 || actual > max_u64 {
        return None;
    }
    usize::try_from(actual).ok()
}
