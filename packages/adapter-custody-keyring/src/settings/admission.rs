//! Private field-level parsers and cross-field invariant checks supporting [`super::admit_keyring_custody_settings`].

use std::collections::BTreeSet;

use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyKdfProfile, CustodyUserPresenceMode,
    DeviceRole, MultiDeviceCustodyMode, WrappingKeyProtectionKind,
};
use serde_json::Value;

use super::interface::{
    DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES, KeyringCustodySettings, KeyringCustodySettingsError,
    KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    KeyringCustodySettingsSchemaVersion, MAX_ALLOWED_IDENTIFIER_SET_ENTRIES,
    MAX_BLOB_STORE_SUBDIR_BYTES, MAX_CALL_DEADLINE_MILLIS, MAX_CUSTODY_BLOB_BYTES,
    MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER, MAX_KEYSTORE_NAMESPACE_BYTES, MAX_LEASE_TTL_MILLIS,
    MAX_RECOVERY_ENVELOPES_PER_CALL, MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
    MAX_USER_PRESENCE_DEADLINE_MILLIS, MIN_BLOB_STORE_SUBDIR_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_CUSTODY_BLOB_BYTES, MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER, MIN_KEYSTORE_NAMESPACE_BYTES,
    MIN_LEASE_TTL_MILLIS, MIN_RECOVERY_ENVELOPES_PER_CALL,
    MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, MIN_UPGRADE_HELD_ENVELOPE_SUITES,
    MIN_USER_PRESENCE_DEADLINE_MILLIS,
};

fn expect_str(
    field: KeyringCustodySettingsField,
    value: &Value,
) -> Result<&str, KeyringCustodySettingsError> {
    value
        .as_str()
        .ok_or(KeyringCustodySettingsError::WrongFieldType {
            field,
            expected: KeyringCustodySettingsExpectedType::String,
        })
}

fn expect_bool(
    field: KeyringCustodySettingsField,
    value: &Value,
) -> Result<bool, KeyringCustodySettingsError> {
    value
        .as_bool()
        .ok_or(KeyringCustodySettingsError::WrongFieldType {
            field,
            expected: KeyringCustodySettingsExpectedType::Boolean,
        })
}

fn expect_u64(
    field: KeyringCustodySettingsField,
    value: &Value,
) -> Result<u64, KeyringCustodySettingsError> {
    value
        .as_u64()
        .ok_or(KeyringCustodySettingsError::WrongFieldType {
            field,
            expected: KeyringCustodySettingsExpectedType::UnsignedInteger,
        })
}

fn admit_u64_bound(
    field: KeyringCustodySettingsField,
    value: &Value,
    min_value: u64,
    max_value: u64,
) -> Result<u64, KeyringCustodySettingsError> {
    let actual_value = expect_u64(field, value)?;
    if actual_value < min_value || actual_value > max_value {
        return Err(KeyringCustodySettingsError::NumericBoundOutOfRange {
            field,
            actual_value,
            min_value,
            max_value,
        });
    }
    Ok(actual_value)
}

fn admit_usize_bound(
    field: KeyringCustodySettingsField,
    value: &Value,
    min_bound: usize,
    max_bound: usize,
) -> Result<usize, KeyringCustodySettingsError> {
    let actual_value = expect_u64(field, value)?;
    let min_value = u64::try_from(min_bound).unwrap_or(u64::MAX);
    let max_value = u64::try_from(max_bound).unwrap_or(u64::MAX);
    let Ok(narrowed) = usize::try_from(actual_value) else {
        return Err(KeyringCustodySettingsError::NumericBoundOutOfRange {
            field,
            actual_value,
            min_value,
            max_value,
        });
    };
    if narrowed < min_bound || narrowed > max_bound {
        return Err(KeyringCustodySettingsError::NumericBoundOutOfRange {
            field,
            actual_value,
            min_value,
            max_value,
        });
    }
    Ok(narrowed)
}

fn admit_identifier_set<T: Ord>(
    field: KeyringCustodySettingsField,
    value: &Value,
    admit_one: fn(&str) -> Result<T, CustodyDeclarationError>,
) -> Result<BTreeSet<T>, KeyringCustodySettingsError> {
    let Some(entries) = value.as_array() else {
        return Err(KeyringCustodySettingsError::WrongFieldType {
            field,
            expected: KeyringCustodySettingsExpectedType::StringArray,
        });
    };
    if entries.is_empty() {
        return Err(KeyringCustodySettingsError::EmptyIdentifierSet { field });
    }
    if entries.len() > MAX_ALLOWED_IDENTIFIER_SET_ENTRIES {
        return Err(
            KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries {
                field,
                actual_entries: entries.len(),
                max_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES,
            },
        );
    }
    let mut set = BTreeSet::new();
    for entry in entries {
        let Some(spelling) = entry.as_str() else {
            return Err(KeyringCustodySettingsError::WrongFieldType {
                field,
                expected: KeyringCustodySettingsExpectedType::StringArray,
            });
        };
        let admitted =
            admit_one(spelling).map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        set.insert(admitted);
    }
    Ok(set)
}

fn admit_keystore_service_namespace(value: &Value) -> Result<String, KeyringCustodySettingsError> {
    let raw = expect_str(KeyringCustodySettingsField::KeystoreServiceNamespace, value)?;
    let byte_length = raw.len();
    let valid_len =
        (MIN_KEYSTORE_NAMESPACE_BYTES..=MAX_KEYSTORE_NAMESPACE_BYTES).contains(&byte_length);
    let valid_chars = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if !valid_len || !valid_chars {
        return Err(KeyringCustodySettingsError::InvalidKeystoreServiceNamespace { byte_length });
    }
    Ok(raw.to_owned())
}

fn admit_blob_store_relative_subdir(value: &Value) -> Result<String, KeyringCustodySettingsError> {
    let raw = expect_str(KeyringCustodySettingsField::BlobStoreRelativeSubdir, value)?;
    let byte_length = raw.len();
    let valid_len =
        (MIN_BLOB_STORE_SUBDIR_BYTES..=MAX_BLOB_STORE_SUBDIR_BYTES).contains(&byte_length);
    let has_forbidden_char = raw.starts_with('/')
        || raw
            .chars()
            .any(|ch| ch == '\\' || ch == ':' || ch == '\0' || ch.is_control());
    let has_bad_segment = raw
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if !valid_len || has_forbidden_char || has_bad_segment {
        return Err(KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir { byte_length });
    }
    Ok(raw.to_owned())
}

pub(super) fn apply_setting_field(
    settings: &mut KeyringCustodySettings,
    field: KeyringCustodySettingsField,
    value: &Value,
) -> Result<(), KeyringCustodySettingsError> {
    match field {
        KeyringCustodySettingsField::SchemaVersion => {
            let version = expect_u64(field, value)?;
            let Ok(wire_code) = u16::try_from(version) else {
                return Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version });
            };
            settings.schema_version =
                KeyringCustodySettingsSchemaVersion::try_from_wire_code(wire_code)?;
        }
        KeyringCustodySettingsField::DeviceRole => {
            let spelling = expect_str(field, value)?;
            settings.device_role = DeviceRole::try_from_name(spelling)
                .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::MultiDeviceMode => {
            let spelling = expect_str(field, value)?;
            settings.multi_device_mode = MultiDeviceCustodyMode::try_from_name(spelling)
                .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::AllowRootPublisherSeed => {
            settings.allow_root_publisher_seed = expect_bool(field, value)?;
        }
        KeyringCustodySettingsField::KeystoreServiceNamespace => {
            settings.keystore_service_namespace = admit_keystore_service_namespace(value)?;
        }
        KeyringCustodySettingsField::BlobStoreRelativeSubdir => {
            settings.blob_store_relative_subdir = admit_blob_store_relative_subdir(value)?;
        }
        KeyringCustodySettingsField::MaxCustodyBlobBytes => {
            settings.max_custody_blob_bytes =
                admit_usize_bound(field, value, MIN_CUSTODY_BLOB_BYTES, MAX_CUSTODY_BLOB_BYTES)?;
        }
        KeyringCustodySettingsField::MaxEntitlementEnvelopesPerHolder => {
            settings.max_entitlement_envelopes_per_holder = admit_usize_bound(
                field,
                value,
                MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER,
                MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER,
            )?;
        }
        KeyringCustodySettingsField::EmittedBlobVersion => {
            let spelling = expect_str(field, value)?;
            settings.emitted_blob_version = CustodyBlobVersion::try_from_name(spelling)
                .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::ReadableBlobVersions => {
            settings.readable_blob_versions =
                admit_identifier_set(field, value, CustodyBlobVersion::try_from_name)?;
        }
        KeyringCustodySettingsField::DefaultKdfProfile => {
            let spelling = expect_str(field, value)?;
            settings.default_kdf_profile = CustodyKdfProfile::try_from_name(spelling)
                .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::AllowedKdfProfiles => {
            settings.allowed_kdf_profiles =
                admit_identifier_set(field, value, CustodyKdfProfile::try_from_name)?;
        }
        KeyringCustodySettingsField::DefaultWrappingKeyProtection => {
            let spelling = expect_str(field, value)?;
            settings.default_wrapping_key_protection =
                WrappingKeyProtectionKind::try_from_name(spelling)
                    .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::AllowedWrappingKeyProtections => {
            settings.allowed_wrapping_key_protections =
                admit_identifier_set(field, value, WrappingKeyProtectionKind::try_from_name)?;
        }
        KeyringCustodySettingsField::DefaultUserPresenceMode => {
            let spelling = expect_str(field, value)?;
            settings.default_user_presence_mode = CustodyUserPresenceMode::try_from_name(spelling)
                .map_err(KeyringCustodySettingsError::CustodyDeclaration)?;
        }
        KeyringCustodySettingsField::AllowedUserPresenceModes => {
            settings.allowed_user_presence_modes =
                admit_identifier_set(field, value, CustodyUserPresenceMode::try_from_name)?;
        }
        KeyringCustodySettingsField::MaxUpgradeHeldEnvelopeSuites => {
            settings.max_upgrade_held_envelope_suites = admit_usize_bound(
                field,
                value,
                MIN_UPGRADE_HELD_ENVELOPE_SUITES,
                DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
            )?;
        }
        KeyringCustodySettingsField::MaxUpgradeEntitlementEnvelopesPerRun => {
            settings.max_upgrade_entitlement_envelopes_per_run = admit_usize_bound(
                field,
                value,
                MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
                MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
            )?;
        }
        KeyringCustodySettingsField::MaxRecoveryEnvelopesPerCall => {
            settings.max_recovery_envelopes_per_call = admit_usize_bound(
                field,
                value,
                MIN_RECOVERY_ENVELOPES_PER_CALL,
                MAX_RECOVERY_ENVELOPES_PER_CALL,
            )?;
        }
        KeyringCustodySettingsField::CredentialStoreCallDeadlineMillis => {
            settings.credential_store_call_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_CALL_DEADLINE_MILLIS,
                MAX_CALL_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::FilesystemCallDeadlineMillis => {
            settings.filesystem_call_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_CALL_DEADLINE_MILLIS,
                MAX_CALL_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::IdempotencyStoreCallDeadlineMillis => {
            settings.idempotency_store_call_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_CALL_DEADLINE_MILLIS,
                MAX_CALL_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::AtRestCipherCallDeadlineMillis => {
            settings.at_rest_cipher_call_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_CALL_DEADLINE_MILLIS,
                MAX_CALL_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::ChainReadCallDeadlineMillis => {
            settings.chain_read_call_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_CALL_DEADLINE_MILLIS,
                MAX_CALL_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::UserPresencePromptDeadlineMillis => {
            settings.user_presence_prompt_deadline_millis = admit_u64_bound(
                field,
                value,
                MIN_USER_PRESENCE_DEADLINE_MILLIS,
                MAX_USER_PRESENCE_DEADLINE_MILLIS,
            )?;
        }
        KeyringCustodySettingsField::LeaseTtlMillis => {
            settings.lease_ttl_millis =
                admit_u64_bound(field, value, MIN_LEASE_TTL_MILLIS, MAX_LEASE_TTL_MILLIS)?;
        }
    }
    Ok(())
}

pub(super) fn validate_cross_field_invariants(
    settings: &KeyringCustodySettings,
) -> Result<(), KeyringCustodySettingsError> {
    if !settings
        .readable_blob_versions
        .contains(&settings.emitted_blob_version)
    {
        return Err(KeyringCustodySettingsError::DefaultNotInAllowedSet {
            field: KeyringCustodySettingsField::EmittedBlobVersion,
        });
    }
    if !settings
        .allowed_kdf_profiles
        .contains(&settings.default_kdf_profile)
    {
        return Err(KeyringCustodySettingsError::DefaultNotInAllowedSet {
            field: KeyringCustodySettingsField::DefaultKdfProfile,
        });
    }
    if !settings
        .allowed_wrapping_key_protections
        .contains(&settings.default_wrapping_key_protection)
    {
        return Err(KeyringCustodySettingsError::DefaultNotInAllowedSet {
            field: KeyringCustodySettingsField::DefaultWrappingKeyProtection,
        });
    }
    if !settings
        .allowed_user_presence_modes
        .contains(&settings.default_user_presence_mode)
    {
        return Err(KeyringCustodySettingsError::DefaultNotInAllowedSet {
            field: KeyringCustodySettingsField::DefaultUserPresenceMode,
        });
    }

    match settings.device_role {
        DeviceRole::Root => {}
        DeviceRole::Reader => {
            match settings.multi_device_mode {
                MultiDeviceCustodyMode::SingleRootOnly => {
                    return Err(KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode);
                }
                MultiDeviceCustodyMode::AccountRegistryPairedReaders => {}
            }
            if settings.allow_root_publisher_seed {
                return Err(KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed);
            }
        }
    }

    let max_inner_call_deadline_millis = settings.max_inner_call_deadline_millis();
    if settings.lease_ttl_millis < max_inner_call_deadline_millis {
        return Err(
            KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline {
                lease_ttl_millis: settings.lease_ttl_millis,
                max_inner_call_deadline_millis,
            },
        );
    }

    Ok(())
}
