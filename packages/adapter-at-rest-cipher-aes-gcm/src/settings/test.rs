//! Unit tests for closed settings identifiers, `Aes256GcmAtRestSettings` accessors and context-form projections, `Aes256GcmAtRestSettingsError` diagnostics and `Error::source`, `test-support` builders/invalidators/mocks, and persisted regression replay (`CR-07`, `IW-05`).

use std::collections::BTreeSet;
use std::error::Error;
use std::time::Duration;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherDomain, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestContextFormDescriptor, AtRestCustodyPurpose, DeviceCustodyRole,
    MAX_AT_REST_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};

use super::{
    AES_256_GCM_SETTINGS_REGRESSION_CASES, AdmitAes256GcmAtRestSettingsDepsOverrides,
    AdmitAes256GcmAtRestSettingsFn, AdmitAes256GcmAtRestSettingsParamsOverrides,
    AdmitAes256GcmAtRestSettingsPayloadCorruptions, AdmitAes256GcmAtRestSettingsPayloadOverrides,
    AdmitAes256GcmAtRestSettingsSuccessReturnOverrides, Aes256GcmAtRestSettingsError,
    Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    Aes256GcmAtRestSettingsOverrides, Aes256GcmAtRestSettingsSchemaVersion,
    Aes256GcmSettingsRegressionCaseOverrides, DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
    DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS, DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES,
    MAX_AES_256_GCM_CALL_DEADLINE_MILLIS, MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
    MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES, MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
    MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS, MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
    MIN_AES_256_GCM_MANAGED_KEY_SLOTS, admit_aes_256_gcm_at_rest_settings,
    build_admit_aes_256_gcm_at_rest_settings_deps, build_admit_aes_256_gcm_at_rest_settings_params,
    build_admit_aes_256_gcm_at_rest_settings_payload,
    build_admit_aes_256_gcm_at_rest_settings_success_return, build_aes_256_gcm_at_rest_settings,
    build_aes_256_gcm_settings_regression_case, build_valid_aes_256_gcm_settings_json,
    invalidate_admit_aes_256_gcm_at_rest_settings_payload, mock_admit_aes_256_gcm_at_rest_settings,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN
/// Contract: every closed variant of Aes256GcmAtRestSettingsSchemaVersion, Aes256GcmAtRestSettingsField, and Aes256GcmAtRestSettingsJsonType exposes distinct lowercase snake-case spellings, strictly ascending Ord matching ALL, and lossless try_from_name/try_from_version_number/TryFrom admission.
/// Arrange: ALL arrays for schema version, field, and JSON type identifiers.
/// Act: query name() (and version_number()), verify strictly ascending Ord via BTreeSet, and round-trip through try_from_name/TryFrom<&str> and try_from_version_number/TryFrom<u32>.
/// Assert: every variant has a distinct spelling matching its declared literal, ALL matches BTreeSet order, and every admission returns Ok(variant).
#[test]
fn closed_identifiers_round_trip_spellings_version_numbers_and_ascending_order() {
    // Arrange
    let expected_field_names = [
        "schema_version",
        "allowed_purposes",
        "allowed_device_roles",
        "allowed_operations",
        "call_deadline_millis",
        "max_plaintext_bytes",
        "max_managed_key_slots",
    ];
    let expected_json_type_names = ["object", "string", "string_array", "unsigned_integer"];

    // Act
    let schema_names: Vec<&str> = Aes256GcmAtRestSettingsSchemaVersion::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    let field_names: Vec<&str> = Aes256GcmAtRestSettingsField::ALL
        .iter()
        .map(|f| f.name())
        .collect();
    let json_type_names: Vec<&str> = Aes256GcmAtRestSettingsJsonType::ALL
        .iter()
        .map(|t| t.name())
        .collect();
    let ordered_fields: Vec<Aes256GcmAtRestSettingsField> = Aes256GcmAtRestSettingsField::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_json_types: Vec<Aes256GcmAtRestSettingsJsonType> =
        Aes256GcmAtRestSettingsJsonType::ALL
            .iter()
            .rev()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    assert_eq!(
        MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
        Aes256GcmAtRestSettingsField::ALL.len()
    );
    assert_eq!(schema_names, vec!["v1"]);
    assert_eq!(
        Aes256GcmAtRestSettingsSchemaVersion::V1.version_number(),
        1_u32
    );
    assert_eq!(
        Aes256GcmAtRestSettingsSchemaVersion::try_from_name("v1"),
        Ok(Aes256GcmAtRestSettingsSchemaVersion::V1)
    );
    assert_eq!(
        Aes256GcmAtRestSettingsSchemaVersion::try_from("v1"),
        Ok(Aes256GcmAtRestSettingsSchemaVersion::V1)
    );
    assert_eq!(
        Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number(1_u32),
        Ok(Aes256GcmAtRestSettingsSchemaVersion::V1)
    );
    assert_eq!(
        Aes256GcmAtRestSettingsSchemaVersion::try_from(1_u32),
        Ok(Aes256GcmAtRestSettingsSchemaVersion::V1)
    );
    assert_eq!(field_names, expected_field_names.to_vec());
    assert_eq!(json_type_names, expected_json_type_names.to_vec());
    assert_eq!(ordered_fields, Aes256GcmAtRestSettingsField::ALL.to_vec());
    assert_eq!(
        ordered_json_types,
        Aes256GcmAtRestSettingsJsonType::ALL.to_vec()
    );
    assert_eq!(
        field_names.iter().copied().collect::<BTreeSet<_>>().len(),
        Aes256GcmAtRestSettingsField::ALL.len()
    );
    assert_eq!(
        json_type_names
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        Aes256GcmAtRestSettingsJsonType::ALL.len()
    );
    for field in Aes256GcmAtRestSettingsField::ALL {
        assert_eq!(
            Aes256GcmAtRestSettingsField::try_from_name(field.name()),
            Ok(field)
        );
        assert_eq!(
            Aes256GcmAtRestSettingsField::try_from(field.name()),
            Ok(field)
        );
    }
    for json_type in Aes256GcmAtRestSettingsJsonType::ALL {
        assert_eq!(
            Aes256GcmAtRestSettingsJsonType::try_from_name(json_type.name()),
            Ok(json_type)
        );
        assert_eq!(
            Aes256GcmAtRestSettingsJsonType::try_from(json_type.name()),
            Ok(json_type)
        );
    }
} // closed_identifiers_round_trip_spellings_version_numbers_and_ascending_order

/// Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-REFUSE-OVERSIZED-TEXT
/// Contract: try_from_name on every closed identifier refuses strings exceeding MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES (64) before scanning spellings or copying text.
/// Arrange: a 65-byte UTF-8 candidate string exceeding the 64-byte ceiling by 1 byte.
/// Act: pass the 65-byte string to try_from_name and TryFrom<&str> on all three closed identifiers.
/// Assert: all three return IdentifierTextExceedsMaximum with field: None, actual_bytes: 65, and max_bytes: 64.
#[test]
fn closed_identifiers_refuse_oversized_text_before_scanning() {
    // Arrange
    let oversized_len = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let oversized = "x".repeat(oversized_len);
    let expected_err = Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
        field: None,
        actual_bytes: oversized_len,
        max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
    };

    // Act
    let schema_res = Aes256GcmAtRestSettingsSchemaVersion::try_from_name(&oversized);
    let schema_trait_res = Aes256GcmAtRestSettingsSchemaVersion::try_from(oversized.as_str());
    let field_res = Aes256GcmAtRestSettingsField::try_from_name(&oversized);
    let field_trait_res = Aes256GcmAtRestSettingsField::try_from(oversized.as_str());
    let json_type_res = Aes256GcmAtRestSettingsJsonType::try_from_name(&oversized);
    let json_type_trait_res = Aes256GcmAtRestSettingsJsonType::try_from(oversized.as_str());

    // Assert
    assert_eq!(schema_res, Err(expected_err.clone()));
    assert_eq!(schema_trait_res, Err(expected_err.clone()));
    assert_eq!(field_res, Err(expected_err.clone()));
    assert_eq!(field_trait_res, Err(expected_err.clone()));
    assert_eq!(json_type_res, Err(expected_err.clone()));
    assert_eq!(json_type_trait_res, Err(expected_err));
} // closed_identifiers_refuse_oversized_text_before_scanning

/// Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: closed identifier try_from_name and try_from_version_number fail closed on unrecognized spellings within 64 bytes and on unsupported numeric versions.
/// Arrange: unknown spellings at 64 bytes and short names ("v2", "unknown_field", "boolean"), plus unsupported version numbers 0_u32 and 2_u32.
/// Act: invoke try_from_name and try_from_version_number across all three closed identifiers.
/// Assert: each call returns its exact Unknown*Name or UnsupportedSchemaVersionNumber variant carrying the candidate value.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_unsupported_version_numbers() {
    // Arrange
    let exact_cap_unknown = "a".repeat(MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES);

    // Act
    let unknown_schema = Aes256GcmAtRestSettingsSchemaVersion::try_from_name("v2");
    let exact_cap_schema = Aes256GcmAtRestSettingsSchemaVersion::try_from_name(&exact_cap_unknown);
    let zero_version = Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number(0_u32);
    let two_version = Aes256GcmAtRestSettingsSchemaVersion::try_from(2_u32);
    let unknown_field = Aes256GcmAtRestSettingsField::try_from_name("unknown_field");
    let unknown_json_type = Aes256GcmAtRestSettingsJsonType::try_from_name("boolean");

    // Assert
    assert_eq!(
        unknown_schema,
        Err(Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
            unrecognized_name: String::from("v2"),
        })
    );
    assert_eq!(
        exact_cap_schema,
        Err(Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
            unrecognized_name: exact_cap_unknown,
        })
    );
    assert_eq!(
        zero_version,
        Err(
            Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
                version_number: 0_u32,
            }
        )
    );
    assert_eq!(
        two_version,
        Err(
            Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
                version_number: 2_u32,
            }
        )
    );
    assert_eq!(
        unknown_field,
        Err(Aes256GcmAtRestSettingsError::UnknownFieldName {
            unrecognized_name: String::from("unknown_field"),
        })
    );
    assert_eq!(
        unknown_json_type,
        Err(Aes256GcmAtRestSettingsError::UnknownJsonTypeName {
            unrecognized_name: String::from("boolean"),
        })
    );
} // closed_identifiers_refuse_unknown_spellings_and_unsupported_version_numbers

/// Covers: CR-07@v2, IW-05@v2, BRANCH-SETTINGS-ACCESSOR-PROJECTIONS, BRANCH-SETTINGS-ADMITS-CONTEXT-FORM
/// Contract: Aes256GcmAtRestSettings accessors return the narrowed identifier, schema version, sets, deadline Duration, plaintext ceiling, managed key slots, operation membership, holder-managed-slot predicate, and exact admitted context forms.
/// Arrange: three admitted settings instances via build_aes_256_gcm_at_rest_settings: Root-only HolderKeyring, InFlightLease-only (no device roles), and PairwiseReaderSync-only (Reader role, 0 slots).
/// Act: invoke every accessor, admits_operation, has_holder_managed_slot_purpose, admits_context_form, and admitted_context_forms across all three instances.
/// Assert: each accessor returns its exact validated value, context forms match purpose and optional device role across all 14 AtRestContextFormDescriptor variants, and admitted_context_forms is non-empty and exact.
#[test]
fn admitted_settings_project_accessors_operations_and_context_forms_accurately() {
    // Arrange
    let root_keyring = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])),
        allowed_device_roles: Some(BTreeSet::from([DeviceCustodyRole::Root])),
        allowed_operations: Some(BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
        ])),
        call_deadline_millis: Some(1_250),
        max_plaintext_bytes: Some(4_096),
        max_managed_key_slots: Some(32),
        ..Default::default()
    });
    let lease_only = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
        ..Default::default()
    });
    let pairwise_only = build_aes_256_gcm_at_rest_settings(Aes256GcmAtRestSettingsOverrides {
        allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::PairwiseReaderSync])),
        ..Default::default()
    });

    // Act
    let root_forms = root_keyring.admitted_context_forms();
    let lease_forms = lease_only.admitted_context_forms();
    let pairwise_forms = pairwise_only.admitted_context_forms();

    // Assert
    assert_eq!(
        root_keyring.member_identifier(),
        AtRestCipherIdentifier::Aes256Gcm
    );
    assert_eq!(
        root_keyring.schema_version(),
        Aes256GcmAtRestSettingsSchemaVersion::V1
    );
    assert_eq!(
        root_keyring.allowed_purposes(),
        &BTreeSet::from([AtRestCustodyPurpose::HolderKeyring])
    );
    assert_eq!(
        root_keyring.allowed_device_roles(),
        &BTreeSet::from([DeviceCustodyRole::Root])
    );
    assert_eq!(
        root_keyring.allowed_operations(),
        &BTreeSet::from([AtRestCipherOperation::Seal, AtRestCipherOperation::Open])
    );
    assert_eq!(root_keyring.call_deadline_millis(), 1_250);
    assert_eq!(root_keyring.call_deadline(), Duration::from_millis(1_250));
    assert_eq!(root_keyring.max_plaintext_bytes(), 4_096);
    assert_eq!(root_keyring.max_managed_key_slots(), 32);
    assert!(root_keyring.admits_operation(AtRestCipherOperation::Seal));
    assert!(root_keyring.admits_operation(AtRestCipherOperation::Open));
    assert!(!root_keyring.admits_operation(AtRestCipherOperation::Erase));
    assert!(root_keyring.has_holder_managed_slot_purpose());
    assert_eq!(
        root_forms,
        BTreeSet::from([
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestContextFormDescriptor::HolderKeyringRootPq,
        ])
    );
    assert!(root_keyring.admits_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm));
    assert!(!root_keyring.admits_context_form(AtRestContextFormDescriptor::HolderKeyringReaderEvm));
    assert!(!root_keyring.admits_context_form(AtRestContextFormDescriptor::InFlightLeaseEvm));

    assert!(lease_only.allowed_device_roles().is_empty());
    assert!(lease_only.has_holder_managed_slot_purpose());
    assert_eq!(
        lease_only.max_managed_key_slots(),
        DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS
    );
    assert_eq!(
        lease_forms,
        BTreeSet::from([
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            AtRestContextFormDescriptor::InFlightLeasePq,
        ])
    );

    assert!(!pairwise_only.has_holder_managed_slot_purpose());
    assert_eq!(pairwise_only.max_managed_key_slots(), 0);
    assert_eq!(
        pairwise_only.call_deadline_millis(),
        DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        pairwise_only.max_plaintext_bytes(),
        DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES
    );
    assert_eq!(
        pairwise_forms,
        BTreeSet::from([
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq,
            AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderEvm,
            AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
        ])
    );
    for form in AtRestContextFormDescriptor::ALL {
        assert_eq!(
            root_keyring.admits_context_form(form),
            root_forms.contains(&form)
        );
        assert_eq!(
            lease_only.admits_context_form(form),
            lease_forms.contains(&form)
        );
        assert_eq!(
            pairwise_only.admits_context_form(form),
            pairwise_forms.contains(&form)
        );
    }
} // admitted_settings_project_accessors_operations_and_context_forms_accurately

/// Covers: CR-07@v2, IW-05@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every Aes256GcmAtRestSettingsError variant formats non-empty secret-free Display text using closed identifier spellings and numeric bounds, is Send + Sync + 'static, and returns Some(source) solely on DeclarationIdentifierRefusal.
/// Arrange: all 23 Aes256GcmAtRestSettingsError variants including DeclarationIdentifierRefusal carrying AtRestCipherDeclarationError::UnknownIdentifierName.
/// Act: verify Send + Sync + 'static, format each variant via Display, and inspect Error::source on every variant.
/// Assert: every formatted message is non-empty, DeclarationIdentifierRefusal downcasts its source to the exact inner AtRestCipherDeclarationError, and all 22 local variants return None from source().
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
    let local_variants = [
        Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
            unrecognized_name: String::from("v9"),
        },
        Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
            version_number: 9_u32,
        },
        Aes256GcmAtRestSettingsError::UnknownFieldName {
            unrecognized_name: String::from("extra"),
        },
        Aes256GcmAtRestSettingsError::UnknownJsonTypeName {
            unrecognized_name: String::from("float"),
        },
        Aes256GcmAtRestSettingsError::RootNotJsonObject,
        Aes256GcmAtRestSettingsError::TooManySettingKeys {
            actual_keys: 8,
            max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
        },
        Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field: None,
            actual_bytes: 65,
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        },
        Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
            field: Some(Aes256GcmAtRestSettingsField::SchemaVersion),
            actual_bytes: 70,
            max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
        },
        Aes256GcmAtRestSettingsError::UnknownSettingKey {
            unrecognized_key: String::from("rogue"),
        },
        Aes256GcmAtRestSettingsError::MissingRequiredField {
            field: Aes256GcmAtRestSettingsField::AllowedPurposes,
        },
        Aes256GcmAtRestSettingsError::WrongFieldType {
            field: Aes256GcmAtRestSettingsField::CallDeadlineMillis,
            expected_type: Aes256GcmAtRestSettingsJsonType::UnsignedInteger,
        },
        Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
            field: Aes256GcmAtRestSettingsField::AllowedOperations,
            actual_len: 4,
            max_len: AtRestCipherOperation::ALL.len(),
        },
        Aes256GcmAtRestSettingsError::DuplicatePurpose {
            purpose: AtRestCustodyPurpose::HolderKeyring,
        },
        Aes256GcmAtRestSettingsError::DuplicateDeviceRole {
            role: DeviceCustodyRole::Reader,
        },
        Aes256GcmAtRestSettingsError::DuplicateOperation {
            operation: AtRestCipherOperation::Seal,
        },
        Aes256GcmAtRestSettingsError::EmptyAllowedPurposes,
        Aes256GcmAtRestSettingsError::EmptyAllowedOperations,
        Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::PairwiseReaderSync,
        },
        Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Root,
        },
        Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
            actual_millis: 5,
            min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
            max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
        },
        Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
            actual_bytes: 0,
            min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
            max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        },
        Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
            actual_slots: 70_000,
            min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
            max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
        },
        Aes256GcmAtRestSettingsError::ManagedKeySlotsForbiddenForPairwiseOnlyScope {
            configured_slots: 4,
        },
    ];

    // Act
    let decl_display = decl_variant.to_string();
    let recovered_source = decl_variant
        .source()
        .and_then(|src| src.downcast_ref::<AtRestCipherDeclarationError>());

    // Assert
    assert!(decl_display.contains("allowed_purposes"));
    assert_eq!(recovered_source, Some(&inner_decl));
    for variant in &local_variants {
        assert!(!variant.to_string().is_empty());
        assert!(variant.source().is_none());
    }
} // error_display_and_source_cover_all_variants_and_preserve_declaration_cause

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS
/// Contract: test-support builders produce valid defaults, invalidator produces rejected documents, mock_admit_aes_256_gcm_at_rest_settings conforms to AdmitAes256GcmAtRestSettingsFn, and persisted regression fixtures stay within MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES and replay fail-closed.
/// Arrange: built deps, params, payload, settings, success return, default invalidator output, function mock pointer, and AES_256_GCM_SETTINGS_REGRESSION_CASES.
/// Act: admit built valid JSON, invoke mock_admit_aes_256_gcm_at_rest_settings, admit default invalidated JSON, and replay every persisted regression fixture.
/// Assert: valid built JSON and function mock succeed with equal defaults, default invalidator fails admission, and every regression fixture is <= 4096 bytes and fails admission cleanly.
#[test]
fn test_support_builders_invalidator_function_mock_and_regression_cases_hold_invariants() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let payload = build_admit_aes_256_gcm_at_rest_settings_payload(
        AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
    );
    let valid_json = build_valid_aes_256_gcm_settings_json(
        AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
    );
    let invalid_json = invalidate_admit_aes_256_gcm_at_rest_settings_payload(
        AdmitAes256GcmAtRestSettingsPayloadCorruptions::default(),
    );
    let expected_success = build_admit_aes_256_gcm_at_rest_settings_success_return(
        AdmitAes256GcmAtRestSettingsSuccessReturnOverrides::default(),
    );
    let fn_ptr: AdmitAes256GcmAtRestSettingsFn = mock_admit_aes_256_gcm_at_rest_settings;
    let built_case = build_aes_256_gcm_settings_regression_case(
        Aes256GcmSettingsRegressionCaseOverrides::default(),
    );

    // Act
    let admitted = admit_aes_256_gcm_at_rest_settings(&deps, params, valid_json);
    let mocked = fn_ptr(&deps, params, invalid_json.clone());
    let invalidated_result = admit_aes_256_gcm_at_rest_settings(&deps, params, invalid_json);

    // Assert
    assert_eq!(
        payload.schema_version,
        Aes256GcmAtRestSettingsSchemaVersion::V1
    );
    assert_eq!(admitted, Ok(expected_success.clone()));
    assert_eq!(mocked, Ok(expected_success));
    assert_eq!(
        invalidated_result,
        Err(Aes256GcmAtRestSettingsError::WrongFieldType {
            field: Aes256GcmAtRestSettingsField::SchemaVersion,
            expected_type: Aes256GcmAtRestSettingsJsonType::String,
        })
    );
    assert!(!built_case.case_name.is_empty());
    assert!(!AES_256_GCM_SETTINGS_REGRESSION_CASES.is_empty());
    for case in AES_256_GCM_SETTINGS_REGRESSION_CASES {
        assert!(!case.case_name.is_empty());
        assert!(case.raw_json.len() <= MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES);
        let parsed: serde_json::Value =
            serde_json::from_str(case.raw_json).expect("regression fixture is valid JSON");
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, parsed);
        assert!(outcome.is_err());
    }
} // test_support_builders_invalidator_function_mock_and_regression_cases_hold_invariants
