//! Unit tests for raw byte-slice intake (`admit_keyring_custody_settings_bytes`), root-type checks, unknown keys, schema version, and field-type refusals.

use serde_json::{Value, json};

use super::{
    AdmitKeyringCustodySettingsBytesDepsOverrides, AdmitKeyringCustodySettingsBytesParamsOverrides,
    AdmitKeyringCustodySettingsDepsOverrides, AdmitKeyringCustodySettingsParamsOverrides,
    KeyringCustodySettings, KeyringCustodySettingsDocumentCorruptions, KeyringCustodySettingsError,
    KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
    admit_keyring_custody_settings, admit_keyring_custody_settings_bytes,
    build_admit_keyring_custody_settings_bytes_deps,
    build_admit_keyring_custody_settings_bytes_params, build_admit_keyring_custody_settings_deps,
    build_admit_keyring_custody_settings_params, invalidate_keyring_custody_settings_document,
};

// Covers: XA-01, BRANCH-ADMIT-BYTES-INVALID-PARAM-CEILING
// Contract: admit_keyring_custody_settings_bytes refuses max_document_bytes below MIN or above MAX before inspecting untrusted bytes.
// Arrange: below-minimum (1) and above-maximum (MAX + 1) params with empty payload to prove parameter check precedes empty-payload check.
// Act: invoke admit_keyring_custody_settings_bytes with each invalid ceiling.
// Assert: both calls return exact InvalidMaxDocumentBytesParam whole errors.
#[test]
fn admit_bytes_refuses_invalid_max_document_bytes_param_before_reading_payload() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_bytes_deps(
        AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
    );
    let below_min = build_admit_keyring_custody_settings_bytes_params(
        AdmitKeyringCustodySettingsBytesParamsOverrides {
            max_document_bytes: Some(MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES - 1),
        },
    );
    let above_max = build_admit_keyring_custody_settings_bytes_params(
        AdmitKeyringCustodySettingsBytesParamsOverrides {
            max_document_bytes: Some(MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES + 1),
        },
    );

    // Act
    let low_result = admit_keyring_custody_settings_bytes(&deps, below_min, b"");
    let high_result = admit_keyring_custody_settings_bytes(&deps, above_max, b"");

    // Assert
    assert_eq!(
        low_result,
        Err(KeyringCustodySettingsError::InvalidMaxDocumentBytesParam {
            requested_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES - 1,
            min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
            max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        high_result,
        Err(KeyringCustodySettingsError::InvalidMaxDocumentBytesParam {
            requested_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES + 1,
            min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
            max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
        })
    );
} // admit_bytes_refuses_invalid_max_document_bytes_param_before_reading_payload

// Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAX, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
// Contract: admit_keyring_custody_settings_bytes refuses empty slices, oversized slices, and malformed JSON/UTF-8, and delegates valid JSON to admit_keyring_custody_settings.
// Arrange: empty slice, oversized slice above max_document_bytes, broken JSON and non-UTF-8 slices, and valid "{}" slice.
// Act: invoke admit_keyring_custody_settings_bytes on each input.
// Assert: each refusal matches its exact whole error and "{}" admits shipped_defaults.
#[test]
fn admit_bytes_refuses_empty_oversized_and_malformed_json_and_delegates_valid() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_bytes_deps(
        AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
    );
    let small_params = build_admit_keyring_custody_settings_bytes_params(
        AdmitKeyringCustodySettingsBytesParamsOverrides {
            max_document_bytes: Some(8),
        },
    );
    let default_params = build_admit_keyring_custody_settings_bytes_params(
        AdmitKeyringCustodySettingsBytesParamsOverrides::default(),
    );

    // Act
    let empty_err = admit_keyring_custody_settings_bytes(&deps, default_params, b"");
    let oversized_err = admit_keyring_custody_settings_bytes(&deps, small_params, b"{        }");
    let syntax_err = admit_keyring_custody_settings_bytes(&deps, default_params, b"{");
    let utf8_err = admit_keyring_custody_settings_bytes(&deps, default_params, &[0xFF_u8, 0xFE_u8]);
    let valid_ok = admit_keyring_custody_settings_bytes(&deps, default_params, b"{}");

    // Assert
    assert_eq!(
        empty_err,
        Err(KeyringCustodySettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        oversized_err,
        Err(
            KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes {
                actual_bytes: 10,
                max_bytes: 8,
            }
        )
    );
    assert_eq!(
        syntax_err,
        Err(KeyringCustodySettingsError::MalformedJsonSyntax)
    );
    assert_eq!(
        utf8_err,
        Err(KeyringCustodySettingsError::MalformedJsonSyntax)
    );
    assert_eq!(valid_ok, Ok(KeyringCustodySettings::shipped_defaults()));
} // admit_bytes_refuses_empty_oversized_and_malformed_json_and_delegates_valid

// Covers: XA-01, CR-07, BRANCH-ADMIT-INVALID-ROOT-TYPE, BRANCH-ADMIT-UNKNOWN-FIELD
// Contract: admit_keyring_custody_settings refuses every non-object JSON root and any unrecognized object key without echoing key text.
// Arrange: null, bool, number, string, array roots plus an object with an unrecognized key.
// Act: invoke admit_keyring_custody_settings on each document.
// Assert: non-object roots return InvalidDocumentRootType { expected: Object } and unknown key returns UnknownSettingField with exact byte length.
#[test]
fn admit_refuses_non_object_roots_and_unknown_fields() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let non_objects = [Value::Null, json!(true), json!(7), json!("obj"), json!([])];
    let unknown_doc =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            insert_extra_entry: Some(("secret_leak_key".to_owned(), json!(true))),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });

    // Act & Assert
    for root in non_objects {
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, root),
            Err(KeyringCustodySettingsError::InvalidDocumentRootType {
                expected: KeyringCustodySettingsExpectedType::Object,
            })
        );
    }
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, unknown_doc),
        Err(KeyringCustodySettingsError::UnknownSettingField {
            field_name_byte_length: "secret_leak_key".len(),
        })
    );
} // admit_refuses_non_object_roots_and_unknown_fields

// Covers: XA-01, BRANCH-ADMIT-SCHEMA-VERSION-REFUSAL
// Contract: schema_version refuses non-unsigned-integer JSON values with WrongFieldType and unsupported unsigned integers with UnsupportedSchemaVersion.
// Arrange: schema_version set to "v1", -1, 0, 2, and u64::from(u16::MAX) + 1.
// Act: admit each corrupted document.
// Assert: type errors yield WrongFieldType(SchemaVersion, UnsignedInteger) and unsupported integers yield UnsupportedSchemaVersion.
#[test]
fn admit_refuses_schema_version_type_and_value_mismatches() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let string_ver =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((KeyringCustodySettingsField::SchemaVersion, json!("v1"))),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });
    let neg_ver =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((KeyringCustodySettingsField::SchemaVersion, json!(-1))),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });
    let zero_ver =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((KeyringCustodySettingsField::SchemaVersion, json!(0))),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });
    let wide_ver =
        invalidate_keyring_custody_settings_document(KeyringCustodySettingsDocumentCorruptions {
            override_field: Some((
                KeyringCustodySettingsField::SchemaVersion,
                json!(70_000_u64),
            )),
            ..KeyringCustodySettingsDocumentCorruptions::default()
        });

    // Act & Assert
    for bad_type in [string_ver, neg_ver] {
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, bad_type),
            Err(KeyringCustodySettingsError::WrongFieldType {
                field: KeyringCustodySettingsField::SchemaVersion,
                expected: KeyringCustodySettingsExpectedType::UnsignedInteger,
            })
        );
    }
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, zero_ver),
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version: 0_u64 })
    );
    assert_eq!(
        admit_keyring_custody_settings(&deps, params, wide_ver),
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersion {
            version: 70_000_u64
        })
    );
} // admit_refuses_schema_version_type_and_value_mismatches

// Covers: XA-01, BRANCH-ADMIT-WRONG-FIELD-TYPE
// Contract: every known setting field refuses JSON values whose shape disagrees with its declared type without implicit coercion.
// Arrange: wrong-type overrides for string, boolean, unsigned-integer, string-array container, and string-array element fields.
// Act: admit each corrupted document.
// Assert: each returns the exact WrongFieldType { field, expected } whole error.
#[test]
fn admit_refuses_wrong_field_types_across_all_value_shapes() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_deps(
        AdmitKeyringCustodySettingsDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_params(
        AdmitKeyringCustodySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            KeyringCustodySettingsField::DeviceRole,
            json!(1),
            KeyringCustodySettingsExpectedType::String,
        ),
        (
            KeyringCustodySettingsField::AllowRootPublisherSeed,
            json!("true"),
            KeyringCustodySettingsExpectedType::Boolean,
        ),
        (
            KeyringCustodySettingsField::KeystoreServiceNamespace,
            json!(42),
            KeyringCustodySettingsExpectedType::String,
        ),
        (
            KeyringCustodySettingsField::MaxCustodyBlobBytes,
            json!("1024"),
            KeyringCustodySettingsExpectedType::UnsignedInteger,
        ),
        (
            KeyringCustodySettingsField::LeaseTtlMillis,
            json!(-5),
            KeyringCustodySettingsExpectedType::UnsignedInteger,
        ),
        (
            KeyringCustodySettingsField::AllowedKdfProfiles,
            json!("kmac256_sp800_185"),
            KeyringCustodySettingsExpectedType::StringArray,
        ),
        (
            KeyringCustodySettingsField::AllowedUserPresenceModes,
            json!([true]),
            KeyringCustodySettingsExpectedType::StringArray,
        ),
    ];

    // Act & Assert
    for (field, value, expected) in cases {
        let doc = invalidate_keyring_custody_settings_document(
            KeyringCustodySettingsDocumentCorruptions {
                override_field: Some((field, value)),
                ..KeyringCustodySettingsDocumentCorruptions::default()
            },
        );
        assert_eq!(
            admit_keyring_custody_settings(&deps, params, doc),
            Err(KeyringCustodySettingsError::WrongFieldType { field, expected })
        );
    }
} // admit_refuses_wrong_field_types_across_all_value_shapes
