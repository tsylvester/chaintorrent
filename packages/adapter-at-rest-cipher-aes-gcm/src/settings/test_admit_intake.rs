//! Unit tests for `admit_aes_256_gcm_at_rest_settings` untrusted JSON intake, closed-schema key checks, missing/wrong-type checks, bounded text/array lengths, identifier spelling admission, and duplicate refusal (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherDomain, AtRestCipherOperation, AtRestCustodyPurpose,
    DeviceCustodyRole,
};

use super::{
    AdmitAes256GcmAtRestSettingsDepsOverrides, AdmitAes256GcmAtRestSettingsParamsOverrides,
    AdmitAes256GcmAtRestSettingsPayloadCorruptions, AdmitAes256GcmAtRestSettingsPayloadOverrides,
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
    admit_aes_256_gcm_at_rest_settings, build_admit_aes_256_gcm_at_rest_settings_deps,
    build_admit_aes_256_gcm_at_rest_settings_params, build_valid_aes_256_gcm_settings_json,
    invalidate_admit_aes_256_gcm_at_rest_settings_payload,
};

/// Covers: CR-07@v2, BRANCH-ADMIT-REFUSE-NON-OBJECT-ROOT
/// Contract: admit_aes_256_gcm_at_rest_settings refuses every non-object JSON value (null, bool, number, string, array) with RootNotJsonObject.
/// Arrange: fieldless deps/params and all five non-object serde_json::Value variants.
/// Act: call admit_aes_256_gcm_at_rest_settings on each non-object document.
/// Assert: every call returns Err(Aes256GcmAtRestSettingsError::RootNotJsonObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let non_objects = [
        serde_json::Value::Null,
        serde_json::json!(true),
        serde_json::json!(42),
        serde_json::json!("v1"),
        serde_json::json!(["v1"]),
    ];

    // Act
    let results: Vec<_> = non_objects
        .into_iter()
        .map(|document| admit_aes_256_gcm_at_rest_settings(&deps, params, document))
        .collect();

    // Assert
    for result in results {
        assert_eq!(result, Err(Aes256GcmAtRestSettingsError::RootNotJsonObject));
    }
} // admit_refuses_non_object_json_roots

/// Covers: CR-07@v2, BRANCH-ADMIT-REFUSE-TOO-MANY-OR-UNKNOWN-KEYS@v2
/// Contract: admit_aes_256_gcm_at_rest_settings refuses objects with >7 keys, keys >64 bytes, and unknown keys before parsing field values.
/// Arrange: an 8-key JSON object, a 3-key object with a 65-byte key, and a 3-key object with an unknown key "rogue_setting".
/// Act: call admit_aes_256_gcm_at_rest_settings on all three objects.
/// Assert: returns TooManySettingKeys, IdentifierTextExceedsMaximum { field: None, .. }, and UnknownSettingKey respectively.
#[test]
fn admit_refuses_too_many_oversized_and_unknown_top_level_keys() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let mut eight_keys = serde_json::Map::new();
    for idx in 0_usize..8_usize {
        eight_keys.insert(format!("k{idx}"), serde_json::Value::Bool(true));
    }
    let oversized_len = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let mut oversized_key_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            allowed_device_roles: Some(None),
            allowed_operations: Some(None),
            call_deadline_millis: Some(None),
            max_plaintext_bytes: Some(None),
            max_managed_key_slots: Some(None),
            ..Default::default()
        });
    oversized_key_doc
        .as_object_mut()
        .expect("valid json is object")
        .insert("k".repeat(oversized_len), serde_json::Value::Null);

    let mut unknown_key_doc =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            allowed_device_roles: Some(None),
            allowed_operations: Some(None),
            call_deadline_millis: Some(None),
            max_plaintext_bytes: Some(None),
            max_managed_key_slots: Some(None),
            ..Default::default()
        });
    unknown_key_doc
        .as_object_mut()
        .expect("valid json is object")
        .insert(String::from("rogue_setting"), serde_json::Value::Bool(true));

    // Act
    let err_too_many =
        admit_aes_256_gcm_at_rest_settings(&deps, params, serde_json::Value::Object(eight_keys));
    let err_oversized_key = admit_aes_256_gcm_at_rest_settings(&deps, params, oversized_key_doc);
    let err_unknown_key = admit_aes_256_gcm_at_rest_settings(&deps, params, unknown_key_doc);

    // Assert
    assert_eq!(
        err_too_many,
        Err(Aes256GcmAtRestSettingsError::TooManySettingKeys {
            actual_keys: 8,
            max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        err_oversized_key,
        Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field: None,
            actual_bytes: oversized_len,
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        })
    );
    assert_eq!(
        err_unknown_key,
        Err(Aes256GcmAtRestSettingsError::UnknownSettingKey {
            unrecognized_key: String::from("rogue_setting"),
        })
    );
} // admit_refuses_too_many_oversized_and_unknown_top_level_keys

/// Covers: CR-07@v2, BRANCH-ADMIT-REFUSE-MISSING-REQUIRED-OR-WRONG-TYPE
/// Contract: admit_aes_256_gcm_at_rest_settings refuses absent schema_version or allowed_purposes and rejects wrong JSON types (including non-string array elements and negative/fractional numbers) across all seven fields.
/// Arrange: objects omitting each required field plus per-field wrong-type documents built via invalidate_admit_aes_256_gcm_at_rest_settings_payload.
/// Act: call admit_aes_256_gcm_at_rest_settings across every missing-required and wrong-type fixture.
/// Assert: each fixture returns its exact MissingRequiredField or WrongFieldType { field, expected_type } error.
#[test]
fn admit_refuses_missing_required_fields_and_wrong_field_types() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let mut missing_version = build_valid_aes_256_gcm_settings_json(
        AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
    );
    missing_version
        .as_object_mut()
        .expect("valid json is object")
        .remove(Aes256GcmAtRestSettingsField::SchemaVersion.name());

    let mut missing_purposes = build_valid_aes_256_gcm_settings_json(
        AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
    );
    missing_purposes
        .as_object_mut()
        .expect("valid json is object")
        .remove(Aes256GcmAtRestSettingsField::AllowedPurposes.name());

    let wrong_type_cases = [
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    schema_version: Some(serde_json::json!(1)),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::SchemaVersion,
            Aes256GcmAtRestSettingsJsonType::String,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_purposes: Some(serde_json::json!("in_flight_lease")),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::AllowedPurposes,
            Aes256GcmAtRestSettingsJsonType::StringArray,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_purposes: Some(serde_json::json!(["in_flight_lease", 7])),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::AllowedPurposes,
            Aes256GcmAtRestSettingsJsonType::StringArray,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_device_roles: Some(serde_json::json!([false])),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::AllowedDeviceRoles,
            Aes256GcmAtRestSettingsJsonType::StringArray,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_operations: Some(serde_json::json!({})),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::AllowedOperations,
            Aes256GcmAtRestSettingsJsonType::StringArray,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    call_deadline_millis: Some(serde_json::json!(-10)),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::CallDeadlineMillis,
            Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    max_plaintext_bytes: Some(serde_json::json!(1024.5)),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::MaxPlaintextBytes,
            Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
        ),
        (
            invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    max_managed_key_slots: Some(serde_json::Value::Null),
                    ..Default::default()
                },
            ),
            Aes256GcmAtRestSettingsField::MaxManagedKeySlots,
            Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
        ),
    ];

    // Act
    let err_missing_version = admit_aes_256_gcm_at_rest_settings(&deps, params, missing_version);
    let err_missing_purposes = admit_aes_256_gcm_at_rest_settings(&deps, params, missing_purposes);

    // Assert
    assert_eq!(
        err_missing_version,
        Err(Aes256GcmAtRestSettingsError::MissingRequiredField {
            field: Aes256GcmAtRestSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        err_missing_purposes,
        Err(Aes256GcmAtRestSettingsError::MissingRequiredField {
            field: Aes256GcmAtRestSettingsField::AllowedPurposes,
        })
    );
    for (document, expected_field, expected_type) in wrong_type_cases {
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, document);
        assert_eq!(
            outcome,
            Err(Aes256GcmAtRestSettingsError::WrongFieldType {
                field: expected_field,
                expected_type,
            })
        );
    }
} // admit_refuses_missing_required_fields_and_wrong_field_types

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2
/// Contract: admit_aes_256_gcm_at_rest_settings enforces 64-byte string ceilings, closed-set array cardinality ceilings, closed schema/declaration spelling admission preserving AtRestCipherDeclarationError as source, and strict duplicate refusal.
/// Arrange: corrupted documents triggering oversized text, oversized arrays, unknown schema version, unknown declaration spellings across purposes/roles/operations, and duplicates across purposes/roles/operations.
/// Act: invoke admit_aes_256_gcm_at_rest_settings across every malformed identifier fixture.
/// Assert: each fixture returns its exact IdentifierTextExceedsMaximum, ArrayLengthExceedsMaximum, UnknownSchemaVersionName, DeclarationIdentifierRefusal (with downcast source equality), or Duplicate* refusal.
#[test]
fn admit_refuses_oversized_strings_oversized_arrays_unknown_spellings_and_duplicates() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let overlong_len = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let overlong = "a".repeat(overlong_len);

    // Act
    let err_overlong_schema = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                schema_version: Some(serde_json::Value::String(overlong.clone())),
                ..Default::default()
            },
        ),
    );
    let err_overlong_purpose = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!([overlong])),
                ..Default::default()
            },
        ),
    );
    let err_overlong_purposes_array = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["a", "b", "c", "d", "e"])),
                ..Default::default()
            },
        ),
    );
    let err_overlong_roles_array = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["root", "reader", "root"])),
                ..Default::default()
            },
        ),
    );
    let err_overlong_ops_array = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["seal", "open", "erase", "seal"])),
                ..Default::default()
            },
        ),
    );
    let err_unknown_schema = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                schema_version: Some(serde_json::json!("v2")),
                ..Default::default()
            },
        ),
    );
    let err_unknown_purpose = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["bogus_purpose"])),
                ..Default::default()
            },
        ),
    );
    let err_unknown_role = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["admin"])),
                ..Default::default()
            },
        ),
    );
    let err_unknown_op = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["rotate"])),
                ..Default::default()
            },
        ),
    );
    let err_dup_purpose = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_purposes: Some(serde_json::json!(["holder_keyring", "holder_keyring"])),
                ..Default::default()
            },
        ),
    );
    let err_dup_role = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_device_roles: Some(serde_json::json!(["reader", "reader"])),
                ..Default::default()
            },
        ),
    );
    let err_dup_op = admit_aes_256_gcm_at_rest_settings(
        &deps,
        params,
        invalidate_admit_aes_256_gcm_at_rest_settings_payload(
            AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                allowed_operations: Some(serde_json::json!(["open", "open"])),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        err_overlong_schema,
        Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field: Some(Aes256GcmAtRestSettingsField::SchemaVersion),
            actual_bytes: overlong_len,
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        })
    );
    assert_eq!(
        err_overlong_purpose,
        Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field: Some(Aes256GcmAtRestSettingsField::AllowedPurposes),
            actual_bytes: overlong_len,
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        })
    );
    assert_eq!(
        err_overlong_purposes_array,
        Err(Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
            field: Aes256GcmAtRestSettingsField::AllowedPurposes,
            actual_len: 5,
            max_len: AtRestCustodyPurpose::ALL.len(),
        })
    );
    assert_eq!(
        err_overlong_roles_array,
        Err(Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
            field: Aes256GcmAtRestSettingsField::AllowedDeviceRoles,
            actual_len: 3,
            max_len: DeviceCustodyRole::ALL.len(),
        })
    );
    assert_eq!(
        err_overlong_ops_array,
        Err(Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
            field: Aes256GcmAtRestSettingsField::AllowedOperations,
            actual_len: 4,
            max_len: AtRestCipherOperation::ALL.len(),
        })
    );
    assert_eq!(
        err_unknown_schema,
        Err(Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
            unrecognized_name: String::from("v2"),
        })
    );
    let expected_purpose_cause = AtRestCipherDeclarationError::UnknownIdentifierName {
        domain: AtRestCipherDomain::CustodyPurpose,
        unrecognized_name: String::from("bogus_purpose"),
    };
    let err_purpose = err_unknown_purpose.expect_err("unknown purpose refused");
    assert_eq!(
        err_purpose,
        Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
            field: Aes256GcmAtRestSettingsField::AllowedPurposes,
            source: expected_purpose_cause.clone(),
        }
    );
    assert_eq!(
        err_purpose
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>()),
        Some(&expected_purpose_cause)
    );
    assert_eq!(
        err_unknown_role,
        Err(Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
            field: Aes256GcmAtRestSettingsField::AllowedDeviceRoles,
            source: AtRestCipherDeclarationError::UnknownIdentifierName {
                domain: AtRestCipherDomain::DeviceRole,
                unrecognized_name: String::from("admin"),
            },
        })
    );
    assert_eq!(
        err_unknown_op,
        Err(Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
            field: Aes256GcmAtRestSettingsField::AllowedOperations,
            source: AtRestCipherDeclarationError::UnknownIdentifierName {
                domain: AtRestCipherDomain::Operation,
                unrecognized_name: String::from("rotate"),
            },
        })
    );
    assert_eq!(
        err_dup_purpose,
        Err(Aes256GcmAtRestSettingsError::DuplicatePurpose {
            purpose: AtRestCustodyPurpose::HolderKeyring,
        })
    );
    assert_eq!(
        err_dup_role,
        Err(Aes256GcmAtRestSettingsError::DuplicateDeviceRole {
            role: DeviceCustodyRole::Reader,
        })
    );
    assert_eq!(
        err_dup_op,
        Err(Aes256GcmAtRestSettingsError::DuplicateOperation {
            operation: AtRestCipherOperation::Open,
        })
    );
} // admit_refuses_oversized_strings_oversized_arrays_unknown_spellings_and_duplicates
