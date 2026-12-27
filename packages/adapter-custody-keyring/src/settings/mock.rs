//! Test-support builders, overrides, standalone function mocks, JSON document invalidator, and regression fixtures for [`super`].

use std::collections::BTreeSet;

use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationDomain, CustodyDeclarationError, CustodyKdfProfile,
    CustodyUserPresenceMode, DeviceRole, MultiDeviceCustodyMode, WrappingKeyProtectionKind,
};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitKeyringCustodySettingsBytesDeps, AdmitKeyringCustodySettingsBytesParams,
    AdmitKeyringCustodySettingsDeps, AdmitKeyringCustodySettingsParams,
    AdmitKeyringCustodySettingsReturn, DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS,
    DEFAULT_BLOB_STORE_RELATIVE_SUBDIR, DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS,
    DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS, DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS,
    DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS, DEFAULT_KEYSTORE_SERVICE_NAMESPACE,
    DEFAULT_LEASE_TTL_MILLIS, DEFAULT_MAX_CUSTODY_BLOB_BYTES,
    DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER,
    DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL,
    DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
    DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS, KeyringCustodySettings,
    KeyringCustodySettingsError, KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    KeyringCustodySettingsRegressionCase, KeyringCustodySettingsSchemaVersion,
    MAX_ALLOWED_IDENTIFIER_SET_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, MIN_CUSTODY_BLOB_BYTES,
    MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
};

/// Test-support override struct for [`AdmitKeyringCustodySettingsDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitKeyringCustodySettingsDepsOverrides {}

/// Builds an [`AdmitKeyringCustodySettingsDeps`] value from overrides.
#[must_use]
pub const fn build_admit_keyring_custody_settings_deps(
    _overrides: AdmitKeyringCustodySettingsDepsOverrides,
) -> AdmitKeyringCustodySettingsDeps {
    AdmitKeyringCustodySettingsDeps {}
}

/// Test-support override struct for [`AdmitKeyringCustodySettingsParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitKeyringCustodySettingsParamsOverrides {}

/// Builds an [`AdmitKeyringCustodySettingsParams`] value from overrides.
#[must_use]
pub const fn build_admit_keyring_custody_settings_params(
    _overrides: AdmitKeyringCustodySettingsParamsOverrides,
) -> AdmitKeyringCustodySettingsParams {
    AdmitKeyringCustodySettingsParams {}
}

/// Test-support override struct for [`AdmitKeyringCustodySettingsBytesDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitKeyringCustodySettingsBytesDepsOverrides {}

/// Builds an [`AdmitKeyringCustodySettingsBytesDeps`] value from overrides.
#[must_use]
pub const fn build_admit_keyring_custody_settings_bytes_deps(
    _overrides: AdmitKeyringCustodySettingsBytesDepsOverrides,
) -> AdmitKeyringCustodySettingsBytesDeps {
    AdmitKeyringCustodySettingsBytesDeps {}
}

/// Test-support override struct for [`AdmitKeyringCustodySettingsBytesParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitKeyringCustodySettingsBytesParamsOverrides {
    /// Optional override for `max_document_bytes`.
    pub max_document_bytes: Option<usize>,
}

/// Builds an [`AdmitKeyringCustodySettingsBytesParams`] value from overrides.
#[must_use]
pub const fn build_admit_keyring_custody_settings_bytes_params(
    overrides: AdmitKeyringCustodySettingsBytesParamsOverrides,
) -> AdmitKeyringCustodySettingsBytesParams {
    AdmitKeyringCustodySettingsBytesParams {
        max_document_bytes: match overrides.max_document_bytes {
            Some(bytes) => bytes,
            None => DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
        },
    }
}

/// Test-support override struct for [`KeyringCustodySettings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodySettingsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<KeyringCustodySettingsSchemaVersion>,
    /// Optional override for `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional override for `multi_device_mode`.
    pub multi_device_mode: Option<MultiDeviceCustodyMode>,
    /// Optional override for `allow_root_publisher_seed`.
    pub allow_root_publisher_seed: Option<bool>,
    /// Optional override for `keystore_service_namespace`.
    pub keystore_service_namespace: Option<String>,
    /// Optional override for `blob_store_relative_subdir`.
    pub blob_store_relative_subdir: Option<String>,
    /// Optional override for `max_custody_blob_bytes`.
    pub max_custody_blob_bytes: Option<usize>,
    /// Optional override for `max_entitlement_envelopes_per_holder`.
    pub max_entitlement_envelopes_per_holder: Option<usize>,
    /// Optional override for `emitted_blob_version`.
    pub emitted_blob_version: Option<CustodyBlobVersion>,
    /// Optional override for `readable_blob_versions`.
    pub readable_blob_versions: Option<BTreeSet<CustodyBlobVersion>>,
    /// Optional override for `default_kdf_profile`.
    pub default_kdf_profile: Option<CustodyKdfProfile>,
    /// Optional override for `allowed_kdf_profiles`.
    pub allowed_kdf_profiles: Option<BTreeSet<CustodyKdfProfile>>,
    /// Optional override for `default_wrapping_key_protection`.
    pub default_wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional override for `allowed_wrapping_key_protections`.
    pub allowed_wrapping_key_protections: Option<BTreeSet<WrappingKeyProtectionKind>>,
    /// Optional override for `default_user_presence_mode`.
    pub default_user_presence_mode: Option<CustodyUserPresenceMode>,
    /// Optional override for `allowed_user_presence_modes`.
    pub allowed_user_presence_modes: Option<BTreeSet<CustodyUserPresenceMode>>,
    /// Optional override for `max_upgrade_held_envelope_suites`.
    pub max_upgrade_held_envelope_suites: Option<usize>,
    /// Optional override for `max_upgrade_entitlement_envelopes_per_run`.
    pub max_upgrade_entitlement_envelopes_per_run: Option<usize>,
    /// Optional override for `max_recovery_envelopes_per_call`.
    pub max_recovery_envelopes_per_call: Option<usize>,
    /// Optional override for `credential_store_call_deadline_millis`.
    pub credential_store_call_deadline_millis: Option<u64>,
    /// Optional override for `filesystem_call_deadline_millis`.
    pub filesystem_call_deadline_millis: Option<u64>,
    /// Optional override for `idempotency_store_call_deadline_millis`.
    pub idempotency_store_call_deadline_millis: Option<u64>,
    /// Optional override for `at_rest_cipher_call_deadline_millis`.
    pub at_rest_cipher_call_deadline_millis: Option<u64>,
    /// Optional override for `chain_read_call_deadline_millis`.
    pub chain_read_call_deadline_millis: Option<u64>,
    /// Optional override for `user_presence_prompt_deadline_millis`.
    pub user_presence_prompt_deadline_millis: Option<u64>,
    /// Optional override for `lease_ttl_millis`.
    pub lease_ttl_millis: Option<u64>,
}

/// Builds a [`KeyringCustodySettings`] value from shipped defaults and explicit test-support overrides.
#[must_use]
pub fn build_keyring_custody_settings(
    overrides: KeyringCustodySettingsOverrides,
) -> KeyringCustodySettings {
    KeyringCustodySettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(KeyringCustodySettingsSchemaVersion::V1),
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        multi_device_mode: overrides
            .multi_device_mode
            .unwrap_or(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        allow_root_publisher_seed: overrides.allow_root_publisher_seed.unwrap_or(false),
        keystore_service_namespace: overrides
            .keystore_service_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_SERVICE_NAMESPACE.to_owned()),
        blob_store_relative_subdir: overrides
            .blob_store_relative_subdir
            .unwrap_or_else(|| DEFAULT_BLOB_STORE_RELATIVE_SUBDIR.to_owned()),
        max_custody_blob_bytes: overrides
            .max_custody_blob_bytes
            .unwrap_or(DEFAULT_MAX_CUSTODY_BLOB_BYTES),
        max_entitlement_envelopes_per_holder: overrides
            .max_entitlement_envelopes_per_holder
            .unwrap_or(DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER),
        emitted_blob_version: overrides
            .emitted_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        readable_blob_versions: overrides
            .readable_blob_versions
            .unwrap_or_else(|| CustodyBlobVersion::ALL.into_iter().collect()),
        default_kdf_profile: overrides
            .default_kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        allowed_kdf_profiles: overrides
            .allowed_kdf_profiles
            .unwrap_or_else(|| CustodyKdfProfile::ALL.into_iter().collect()),
        default_wrapping_key_protection: overrides
            .default_wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        allowed_wrapping_key_protections: overrides
            .allowed_wrapping_key_protections
            .unwrap_or_else(|| WrappingKeyProtectionKind::ALL.into_iter().collect()),
        default_user_presence_mode: overrides
            .default_user_presence_mode
            .unwrap_or(CustodyUserPresenceMode::KeystoreAndDaemonPrompt),
        allowed_user_presence_modes: overrides
            .allowed_user_presence_modes
            .unwrap_or_else(|| CustodyUserPresenceMode::ALL.into_iter().collect()),
        max_upgrade_held_envelope_suites: overrides
            .max_upgrade_held_envelope_suites
            .unwrap_or(DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES),
        max_upgrade_entitlement_envelopes_per_run: overrides
            .max_upgrade_entitlement_envelopes_per_run
            .unwrap_or(DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN),
        max_recovery_envelopes_per_call: overrides
            .max_recovery_envelopes_per_call
            .unwrap_or(DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL),
        credential_store_call_deadline_millis: overrides
            .credential_store_call_deadline_millis
            .unwrap_or(DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS),
        filesystem_call_deadline_millis: overrides
            .filesystem_call_deadline_millis
            .unwrap_or(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS),
        idempotency_store_call_deadline_millis: overrides
            .idempotency_store_call_deadline_millis
            .unwrap_or(DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS),
        at_rest_cipher_call_deadline_millis: overrides
            .at_rest_cipher_call_deadline_millis
            .unwrap_or(DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS),
        chain_read_call_deadline_millis: overrides
            .chain_read_call_deadline_millis
            .unwrap_or(DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS),
        user_presence_prompt_deadline_millis: overrides
            .user_presence_prompt_deadline_millis
            .unwrap_or(DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS),
        lease_ttl_millis: overrides
            .lease_ttl_millis
            .unwrap_or(DEFAULT_LEASE_TTL_MILLIS),
    }
}

/// Test-support override struct for [`KeyringCustodySettingsRegressionCase`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodySettingsRegressionCaseOverrides {
    /// Optional override for `label`.
    pub label: Option<String>,
    /// Optional override for `raw_bytes`.
    pub raw_bytes: Option<Vec<u8>>,
    /// Optional override for `max_document_bytes`.
    pub max_document_bytes: Option<usize>,
    /// Optional override for `expected_error`.
    pub expected_error: Option<KeyringCustodySettingsError>,
}

/// Builds a [`KeyringCustodySettingsRegressionCase`] from defaults and overrides.
#[must_use]
pub fn build_keyring_custody_settings_regression_case(
    overrides: KeyringCustodySettingsRegressionCaseOverrides,
) -> KeyringCustodySettingsRegressionCase {
    KeyringCustodySettingsRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| "empty-settings-document".to_owned()),
        raw_bytes: overrides.raw_bytes.unwrap_or_default(),
        max_document_bytes: overrides
            .max_document_bytes
            .unwrap_or(DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES),
        expected_error: overrides
            .expected_error
            .unwrap_or(KeyringCustodySettingsError::EmptySettingsDocument),
    }
}

/// Standalone function mock matching [`super::AdmitKeyringCustodySettingsFn`].
pub fn mock_admit_keyring_custody_settings(
    _deps: &AdmitKeyringCustodySettingsDeps,
    _params: AdmitKeyringCustodySettingsParams,
    _payload: Value,
) -> AdmitKeyringCustodySettingsReturn {
    Ok(build_keyring_custody_settings(
        KeyringCustodySettingsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::AdmitKeyringCustodySettingsBytesFn`].
pub fn mock_admit_keyring_custody_settings_bytes(
    _deps: &AdmitKeyringCustodySettingsBytesDeps,
    _params: AdmitKeyringCustodySettingsBytesParams,
    _payload: &[u8],
) -> AdmitKeyringCustodySettingsReturn {
    Ok(build_keyring_custody_settings(
        KeyringCustodySettingsOverrides::default(),
    ))
}

/// Serializes a [`KeyringCustodySettings`] instance into its canonical JSON object representation.
#[must_use]
pub fn keyring_custody_settings_to_json_value(settings: &KeyringCustodySettings) -> Value {
    let readable_blob_versions: Vec<Value> = settings
        .readable_blob_versions
        .iter()
        .map(|item| Value::String(item.name().to_owned()))
        .collect();
    let allowed_kdf_profiles: Vec<Value> = settings
        .allowed_kdf_profiles
        .iter()
        .map(|item| Value::String(item.name().to_owned()))
        .collect();
    let allowed_wrapping_key_protections: Vec<Value> = settings
        .allowed_wrapping_key_protections
        .iter()
        .map(|item| Value::String(item.name().to_owned()))
        .collect();
    let allowed_user_presence_modes: Vec<Value> = settings
        .allowed_user_presence_modes
        .iter()
        .map(|item| Value::String(item.name().to_owned()))
        .collect();

    json!({
        "schema_version": settings.schema_version.wire_code(),
        "device_role": settings.device_role.name(),
        "multi_device_mode": settings.multi_device_mode.name(),
        "allow_root_publisher_seed": settings.allow_root_publisher_seed,
        "keystore_service_namespace": settings.keystore_service_namespace,
        "blob_store_relative_subdir": settings.blob_store_relative_subdir,
        "max_custody_blob_bytes": settings.max_custody_blob_bytes,
        "max_entitlement_envelopes_per_holder": settings.max_entitlement_envelopes_per_holder,
        "emitted_blob_version": settings.emitted_blob_version.name(),
        "readable_blob_versions": readable_blob_versions,
        "default_kdf_profile": settings.default_kdf_profile.name(),
        "allowed_kdf_profiles": allowed_kdf_profiles,
        "default_wrapping_key_protection": settings.default_wrapping_key_protection.name(),
        "allowed_wrapping_key_protections": allowed_wrapping_key_protections,
        "default_user_presence_mode": settings.default_user_presence_mode.name(),
        "allowed_user_presence_modes": allowed_user_presence_modes,
        "max_upgrade_held_envelope_suites": settings.max_upgrade_held_envelope_suites,
        "max_upgrade_entitlement_envelopes_per_run": settings.max_upgrade_entitlement_envelopes_per_run,
        "max_recovery_envelopes_per_call": settings.max_recovery_envelopes_per_call,
        "credential_store_call_deadline_millis": settings.credential_store_call_deadline_millis,
        "filesystem_call_deadline_millis": settings.filesystem_call_deadline_millis,
        "idempotency_store_call_deadline_millis": settings.idempotency_store_call_deadline_millis,
        "at_rest_cipher_call_deadline_millis": settings.at_rest_cipher_call_deadline_millis,
        "chain_read_call_deadline_millis": settings.chain_read_call_deadline_millis,
        "user_presence_prompt_deadline_millis": settings.user_presence_prompt_deadline_millis,
        "lease_ttl_millis": settings.lease_ttl_millis,
    })
}

/// Targeted JSON document corruptions applied by [`invalidate_keyring_custody_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodySettingsDocumentCorruptions {
    /// Replaces the entire root JSON object with a non-object value when set.
    pub replace_root_with: Option<Value>,
    /// Inserts an arbitrary key/value pair into the JSON object when set.
    pub insert_extra_entry: Option<(String, Value)>,
    /// Overwrites a declared field's JSON value when set.
    pub override_field: Option<(KeyringCustodySettingsField, Value)>,
    /// Removes a declared field from the JSON object when set.
    pub remove_field: Option<KeyringCustodySettingsField>,
    /// Sets a second declared field override for multi-field invariant tests when set.
    pub secondary_override_field: Option<(KeyringCustodySettingsField, Value)>,
}

/// Produces a deliberately corrupted settings JSON document starting from canonical shipped defaults.
#[must_use]
pub fn invalidate_keyring_custody_settings_document(
    corruptions: KeyringCustodySettingsDocumentCorruptions,
) -> Value {
    if let Some(root) = corruptions.replace_root_with {
        return root;
    }

    let base = build_keyring_custody_settings(KeyringCustodySettingsOverrides::default());
    let mut object = match keyring_custody_settings_to_json_value(&base) {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Map::new()
        }
    };

    if let Some(field) = corruptions.remove_field {
        object.remove(field.name());
    }
    if let Some((field, value)) = corruptions.override_field {
        object.insert(field.name().to_owned(), value);
    }
    if let Some((field, value)) = corruptions.secondary_override_field {
        object.insert(field.name().to_owned(), value);
    }
    if let Some((key, value)) = corruptions.insert_extra_entry {
        object.insert(key, value);
    }

    Value::Object(object)
}

/// Returns persisted reduced regression cases replayed by unit tests and the `settings` fuzz target (`XA-01`).
#[must_use]
pub fn persisted_keyring_custody_settings_regression_cases()
-> Vec<KeyringCustodySettingsRegressionCase> {
    vec![
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("param-ceiling-below-min".to_owned()),
                raw_bytes: Some(b"{}".to_vec()),
                max_document_bytes: Some(1),
                expected_error: Some(KeyringCustodySettingsError::InvalidMaxDocumentBytesParam {
                    requested_bytes: 1,
                    min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
                    max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides::default(),
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("malformed-json-syntax".to_owned()),
                raw_bytes: Some(b"{".to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::MalformedJsonSyntax),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("non-object-root-array".to_owned()),
                raw_bytes: Some(b"[]".to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::InvalidDocumentRootType {
                    expected: KeyringCustodySettingsExpectedType::Object,
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("unknown-field-key".to_owned()),
                raw_bytes: Some(br#"{"unexpected_key":1}"#.to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::UnknownSettingField {
                    field_name_byte_length: 14,
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("unsupported-schema-version-u64".to_owned()),
                raw_bytes: Some(br#"{"schema_version":999999}"#.to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::UnsupportedSchemaVersion {
                    version: 999_999,
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("oversized-allowed-kdf-profiles".to_owned()),
                raw_bytes: Some(
                    br#"{"allowed_kdf_profiles":["kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185","kmac256_sp800_185"]}"#.to_vec(),
                ),
                max_document_bytes: None,
                expected_error: Some(
                    KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries {
                        field: KeyringCustodySettingsField::AllowedKdfProfiles,
                        actual_entries: 17,
                        max_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES,
                    },
                ),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("unknown-custody-device-role".to_owned()),
                raw_bytes: Some(br#"{"device_role":"ghost"}"#.to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::CustodyDeclaration(
                    CustodyDeclarationError::UnknownIdentifierName {
                        domain: CustodyDeclarationDomain::DeviceRole,
                        unrecognized_name: "ghost".to_owned(),
                    },
                )),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("traversal-subdir-dotdot".to_owned()),
                raw_bytes: Some(br#"{"blob_store_relative_subdir":"custody/../escape"}"#.to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir {
                    byte_length: 17,
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("blob-bytes-below-min".to_owned()),
                raw_bytes: Some(br#"{"max_custody_blob_bytes":152}"#.to_vec()),
                max_document_bytes: None,
                expected_error: Some(KeyringCustodySettingsError::NumericBoundOutOfRange {
                    field: KeyringCustodySettingsField::MaxCustodyBlobBytes,
                    actual_value: 152,
                    min_value: u64::try_from(MIN_CUSTODY_BLOB_BYTES).unwrap_or(u64::MAX),
                    max_value: u64::try_from(super::interface::MAX_CUSTODY_BLOB_BYTES)
                        .unwrap_or(u64::MAX),
                }),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("reader-forbids-single-root-only".to_owned()),
                raw_bytes: Some(
                    br#"{"device_role":"reader","multi_device_mode":"single_root_only"}"#.to_vec(),
                ),
                max_document_bytes: None,
                expected_error: Some(
                    KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode,
                ),
            },
        ),
        build_keyring_custody_settings_regression_case(
            KeyringCustodySettingsRegressionCaseOverrides {
                label: Some("lease-below-max-inner-deadline".to_owned()),
                raw_bytes: Some(
                    br#"{"chain_read_call_deadline_millis":300000,"lease_ttl_millis":60000}"#
                        .to_vec(),
                ),
                max_document_bytes: None,
                expected_error: Some(
                    KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline {
                        lease_ttl_millis: 60_000,
                        max_inner_call_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
                    },
                ),
            },
        ),
    ]
}
