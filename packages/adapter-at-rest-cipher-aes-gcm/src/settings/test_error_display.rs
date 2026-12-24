//! Unit tests for `Aes256GcmAtRestSettingsError` `Display` diagnostics and `std::error::Error::source` (`CR-07`, `IW-05`).

use std::error::Error;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherDomain, AtRestCipherOperation, AtRestCustodyPurpose,
    DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};

use super::{
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    MAX_AES_256_GCM_CALL_DEADLINE_MILLIS, MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: CR-07@v2, IW-05@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every Aes256GcmAtRestSettingsError variant formats exact secret-free Display text using closed identifier spellings and numeric bounds, is Send + Sync + 'static, and returns Some(source) solely on DeclarationIdentifierRefusal.
/// Arrange: all 23 Aes256GcmAtRestSettingsError variants, IdentifierTextExceedsMaximum both with and without a field, each paired with its whole expected message.
/// Act: format each variant via Display and inspect Error::source on each.
/// Assert: every message equals its expected text, DeclarationIdentifierRefusal downcasts its source to the exact inner AtRestCipherDeclarationError, and all 22 local variants return None from source().
#[test]
fn error_display_and_source_cover_all_variants_and_preserve_declaration_cause() {
    // Arrange
    assert_error_is_send_sync_static::<Aes256GcmAtRestSettingsError>();
    let inner_decl = AtRestCipherDeclarationError::UnknownIdentifierName {
        domain: AtRestCipherDomain::CustodyPurpose,
        unrecognized_name: String::from("bad_purpose"),
    };
    let decl_variant = Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
        field: Aes256GcmAtRestSettingsField::AllowedPurposes,
        source: inner_decl.clone(),
    };
    let expected_decl_display = format!(
        "AES-256-GCM at-rest settings field 'allowed_purposes' declaration identifier refused: {inner_decl}"
    );
    let local_cases = [
        (
            Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
                unrecognized_name: String::from("v9"),
            },
            "unrecognized AES-256-GCM at-rest settings schema version name 'v9'",
        ),
        (
            Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
                version_number: 9_u32,
            },
            "unsupported AES-256-GCM at-rest settings schema version number 9",
        ),
        (
            Aes256GcmAtRestSettingsError::UnknownFieldName {
                unrecognized_name: String::from("extra"),
            },
            "unrecognized AES-256-GCM at-rest settings field name 'extra'",
        ),
        (
            Aes256GcmAtRestSettingsError::UnknownJsonTypeName {
                unrecognized_name: String::from("float"),
            },
            "unrecognized AES-256-GCM at-rest settings JSON type name 'float'",
        ),
        (
            Aes256GcmAtRestSettingsError::RootNotJsonObject,
            "AES-256-GCM at-rest settings root document must be a JSON object",
        ),
        (
            Aes256GcmAtRestSettingsError::TooManySettingKeys {
                actual_keys: 8,
                max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
            },
            "AES-256-GCM at-rest settings object has 8 keys, exceeding maximum 7",
        ),
        (
            Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes: 65,
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            },
            "AES-256-GCM at-rest settings identifier text length 65 bytes exceeds maximum 64",
        ),
        (
            Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: Some(Aes256GcmAtRestSettingsField::SchemaVersion),
                actual_bytes: 70,
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            },
            "AES-256-GCM at-rest settings field 'schema_version' identifier text length 70 bytes exceeds maximum 64",
        ),
        (
            Aes256GcmAtRestSettingsError::UnknownSettingKey {
                unrecognized_key: String::from("rogue"),
            },
            "unrecognized AES-256-GCM at-rest settings key 'rogue'",
        ),
        (
            Aes256GcmAtRestSettingsError::MissingRequiredField {
                field: Aes256GcmAtRestSettingsField::AllowedPurposes,
            },
            "missing required AES-256-GCM at-rest settings field 'allowed_purposes'",
        ),
        (
            Aes256GcmAtRestSettingsError::WrongFieldType {
                field: Aes256GcmAtRestSettingsField::CallDeadlineMillis,
                expected_type: Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
            },
            "AES-256-GCM at-rest settings field 'call_deadline_millis' must have JSON type 'unsigned_integer'",
        ),
        (
            Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
                field: Aes256GcmAtRestSettingsField::AllowedOperations,
                actual_len: 4,
                max_len: AtRestCipherOperation::ALL.len(),
            },
            "AES-256-GCM at-rest settings array 'allowed_operations' has 4 entries, exceeding maximum 3",
        ),
        (
            Aes256GcmAtRestSettingsError::DuplicatePurpose {
                purpose: AtRestCustodyPurpose::HolderKeyring,
            },
            "AES-256-GCM at-rest settings 'allowed_purposes' repeats custody purpose 'holder_keyring'",
        ),
        (
            Aes256GcmAtRestSettingsError::DuplicateDeviceRole {
                role: DeviceCustodyRole::Reader,
            },
            "AES-256-GCM at-rest settings 'allowed_device_roles' repeats device role 'reader'",
        ),
        (
            Aes256GcmAtRestSettingsError::DuplicateOperation {
                operation: AtRestCipherOperation::Seal,
            },
            "AES-256-GCM at-rest settings 'allowed_operations' repeats operation 'seal'",
        ),
        (
            Aes256GcmAtRestSettingsError::EmptyAllowedPurposes,
            "AES-256-GCM at-rest settings 'allowed_purposes' must not be empty",
        ),
        (
            Aes256GcmAtRestSettingsError::EmptyAllowedOperations,
            "AES-256-GCM at-rest settings 'allowed_operations' must not be empty",
        ),
        (
            Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
                purpose: AtRestCustodyPurpose::PairwiseReaderSync,
            },
            "AES-256-GCM at-rest settings purpose 'pairwise_reader_sync' requires a compatible device role in 'allowed_device_roles'",
        ),
        (
            Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
                role: DeviceCustodyRole::Root,
            },
            "AES-256-GCM at-rest settings device role 'root' is unused by every admitted custody purpose",
        ),
        (
            Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
                actual_millis: 5,
                min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
            },
            "AES-256-GCM at-rest settings 'call_deadline_millis' value 5 ms lies outside 10..=60000 ms",
        ),
        (
            Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            },
            "AES-256-GCM at-rest settings 'max_plaintext_bytes' value 0 lies outside 1..=8388608 bytes",
        ),
        (
            Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
                actual_slots: 70_000,
                min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
                max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
            },
            "AES-256-GCM at-rest settings 'max_managed_key_slots' value 70000 lies outside 1..=65536",
        ),
        (
            Aes256GcmAtRestSettingsError::ManagedKeySlotsForbiddenForPairwiseOnlyScope {
                configured_slots: 4,
            },
            "AES-256-GCM at-rest settings 'max_managed_key_slots' value 4 must be 0 when only 'pairwise_reader_sync' is admitted",
        ),
    ];

    // Act
    let decl_display = decl_variant.to_string();
    let recovered_source = decl_variant
        .source()
        .and_then(|src| src.downcast_ref::<AtRestCipherDeclarationError>());

    // Assert
    assert_eq!(decl_display, expected_decl_display);
    assert_eq!(recovered_source, Some(&inner_decl));
    for (variant, expected_display) in &local_cases {
        assert_eq!(variant.to_string(), *expected_display);
        assert!(variant.source().is_none());
    }
} // error_display_and_source_cover_all_variants_and_preserve_declaration_cause
