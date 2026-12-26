//! Unit tests for `Kmac256SettingsJsonKind`, `AdmitKmac256SettingsPayload`, `Kmac256Settings`, and `admit_kmac256_settings` branch contracts.

use std::collections::{BTreeMap, BTreeSet};

use kdf_port::declaration::KdfIdentifier;

use super::{
    AdmitKmac256SettingsDepsOverrides, AdmitKmac256SettingsEmptyObjectParamsOverrides,
    AdmitKmac256SettingsFn, AdmitKmac256SettingsParamsOverrides, AdmitKmac256SettingsPayload,
    AdmitKmac256SettingsPayloadConstructorParamsCorruptions,
    AdmitKmac256SettingsPayloadConstructorParamsOverrides,
    AdmitKmac256SettingsSuccessReturnOverrides, KMAC256_DECLARED_SETTING_COUNT,
    KMAC256_MEMBER_IDENTIFIER, Kmac256Settings, Kmac256SettingsAdmittedParamsOverrides,
    Kmac256SettingsConfigurationRefusal, Kmac256SettingsConstructorParamsCorruptions,
    Kmac256SettingsConstructorParamsOverrides, Kmac256SettingsJsonKind, admit_kmac256_settings,
    build_admit_kmac256_settings_deps, build_admit_kmac256_settings_empty_object_params,
    build_admit_kmac256_settings_params, build_admit_kmac256_settings_payload_constructor_params,
    build_admit_kmac256_settings_success_return, build_kmac256_settings_admitted_params,
    build_kmac256_settings_constructor_params,
    invalidate_admit_kmac256_settings_payload_constructor_params,
    invalidate_kmac256_settings_constructor_params, mock_admit_kmac256_settings,
};

/// Covers: CR-05@v2, BRANCH-JSON-KIND-SPELLING, BRANCH-JSON-KIND-WIRE-CODE, BRANCH-JSON-KIND-FROM-VALUE, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME, BRANCH-JSON-KIND-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed Kmac256SettingsJsonKind variant projects a distinct canonical lowercase spelling and nonzero wire code across 1..=6, classifies matching serde_json::Value variants, and admits known names and wire codes via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: table of all six Kmac256SettingsJsonKind variants paired with independent expected spellings, nonzero u8 wire codes, and representative serde_json::Value documents.
/// Act: evaluate ALL, name(), wire_code(), from_json_value(), try_from_name(), TryFrom<&str>, try_from_wire_code(), and TryFrom<u8> across all six rows.
/// Assert: ALL matches the six-variant sequence, all six spellings and wire codes are distinct and equal expected literals, 0_u8 is absent from ALL, from_json_value returns each row's variant, and name/wire-code admissions return Ok(variant).
#[test]
fn json_kind_spellings_wire_codes_classification_and_admissions_round_trip() {
    // Arrange
    let cases = [
        (
            "json_null",
            Kmac256SettingsJsonKind::Null,
            "null",
            1_u8,
            serde_json::Value::Null,
        ),
        (
            "json_bool",
            Kmac256SettingsJsonKind::Bool,
            "bool",
            2_u8,
            serde_json::Value::Bool(true),
        ),
        (
            "json_number",
            Kmac256SettingsJsonKind::Number,
            "number",
            3_u8,
            serde_json::Value::Number(serde_json::Number::from(42_u64)),
        ),
        (
            "json_string",
            Kmac256SettingsJsonKind::String,
            "string",
            4_u8,
            serde_json::Value::String("sample".to_owned()),
        ),
        (
            "json_array",
            Kmac256SettingsJsonKind::Array,
            "array",
            5_u8,
            serde_json::Value::Array(vec![serde_json::Value::Null]),
        ),
        (
            "json_object",
            Kmac256SettingsJsonKind::Object,
            "object",
            6_u8,
            invalidate_admit_kmac256_settings_payload_constructor_params(
                AdmitKmac256SettingsPayloadConstructorParamsCorruptions::default(),
            ),
        ),
    ];

    // Act
    let distinct_names: BTreeSet<&str> = Kmac256SettingsJsonKind::ALL
        .iter()
        .map(|variant| variant.name())
        .collect();
    let distinct_codes: BTreeSet<u8> = Kmac256SettingsJsonKind::ALL
        .iter()
        .map(|variant| variant.wire_code())
        .collect();

    // Assert
    assert_eq!(
        Kmac256SettingsJsonKind::ALL,
        [
            Kmac256SettingsJsonKind::Null,
            Kmac256SettingsJsonKind::Bool,
            Kmac256SettingsJsonKind::Number,
            Kmac256SettingsJsonKind::String,
            Kmac256SettingsJsonKind::Array,
            Kmac256SettingsJsonKind::Object,
        ]
    );
    assert_eq!(distinct_names.len(), 6);
    assert_eq!(distinct_codes.len(), 6);
    assert!(!distinct_codes.contains(&0_u8));
    for (case_name, variant, expected_name, expected_code, sample_json) in cases {
        assert_eq!(variant.name(), expected_name, "{case_name}: spelling");
        assert_eq!(variant.wire_code(), expected_code, "{case_name}: wire_code");
        assert_eq!(
            Kmac256SettingsJsonKind::from_json_value(&sample_json),
            variant,
            "{case_name}: from_json_value"
        );
        assert_eq!(
            Kmac256SettingsJsonKind::try_from_name(expected_name),
            Ok(variant),
            "{case_name}: try_from_name"
        );
        assert_eq!(
            Kmac256SettingsJsonKind::try_from(expected_name),
            Ok(variant),
            "{case_name}: TryFrom<&str>"
        );
        assert_eq!(
            Kmac256SettingsJsonKind::try_from_wire_code(expected_code),
            Ok(variant),
            "{case_name}: try_from_wire_code"
        );
        assert_eq!(
            Kmac256SettingsJsonKind::try_from(expected_code),
            Ok(variant),
            "{case_name}: TryFrom<u8>"
        );
    }
} // json_kind_spellings_wire_codes_classification_and_admissions_round_trip

/// Covers: CR-05@v2, BRANCH-PAYLOAD-NON-OBJECT-DOCUMENT
/// Contract: AdmitKmac256SettingsPayload::try_new and Kmac256Settings::try_new refuse Null, Bool, Number, String, and Array JSON documents with NonObjectDocument naming KdfIdentifier::Kmac256 and the exact Kmac256SettingsJsonKind.
/// Arrange: table of all five non-object JSON value kinds corrupted via invalidate_admit_kmac256_settings_payload_constructor_params and invalidate_kmac256_settings_constructor_params and wrapped via build_admit_kmac256_settings_payload_constructor_params and build_kmac256_settings_constructor_params.
/// Act: call AdmitKmac256SettingsPayload::try_new and Kmac256Settings::try_new for each non-object case.
/// Assert: both constructors return Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument { member: KdfIdentifier::Kmac256, actual_kind }).
#[test]
fn payload_and_settings_try_new_refuse_non_object_json_documents() {
    // Arrange
    let cases = [
        (
            "null_document",
            serde_json::Value::Null,
            Kmac256SettingsJsonKind::Null,
        ),
        (
            "bool_document",
            serde_json::Value::Bool(false),
            Kmac256SettingsJsonKind::Bool,
        ),
        (
            "number_document",
            serde_json::Value::Number(serde_json::Number::from(256_u64)),
            Kmac256SettingsJsonKind::Number,
        ),
        (
            "string_document",
            serde_json::Value::String("{}".to_owned()),
            Kmac256SettingsJsonKind::String,
        ),
        (
            "array_document",
            serde_json::Value::Array(vec![
                build_admit_kmac256_settings_payload_constructor_params(
                    AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
                )
                .document,
            ]),
            Kmac256SettingsJsonKind::Array,
        ),
    ];

    for (case_name, non_object_value, expected_kind) in cases {
        let corrupted_payload_doc = invalidate_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
                non_object_document: Some(non_object_value.clone()),
                unexpected_entries: None,
            },
        );
        let corrupted_settings_doc = invalidate_kmac256_settings_constructor_params(
            Kmac256SettingsConstructorParamsCorruptions {
                non_object_document: Some(non_object_value),
                unexpected_entries: None,
            },
        );
        let payload_params = build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides {
                document: Some(corrupted_payload_doc),
            },
        );
        let settings_params =
            build_kmac256_settings_constructor_params(Kmac256SettingsConstructorParamsOverrides {
                document: Some(corrupted_settings_doc),
            });

        // Act
        let payload_outcome = AdmitKmac256SettingsPayload::try_new(payload_params);
        let settings_outcome = Kmac256Settings::try_new(settings_params);

        // Assert
        let expected_error = Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: expected_kind,
        };
        assert_eq!(
            payload_outcome,
            Err(expected_error.clone()),
            "{case_name}: payload try_new"
        );
        assert_eq!(
            settings_outcome,
            Err(expected_error),
            "{case_name}: settings try_new"
        );
    }
} // payload_and_settings_try_new_refuse_non_object_json_documents

/// Covers: CR-05@v2, BRANCH-PAYLOAD-UNEXPECTED-KEYS
/// Contract: AdmitKmac256SettingsPayload::try_new and Kmac256Settings::try_new refuse non-empty JSON objects with UnexpectedKeys containing canonically sorted key names and dropping all untrusted JSON values.
/// Arrange: default, single-key, and multi-key corrupted JSON objects carrying sentinel secret values produced via invalidate_admit_kmac256_settings_payload_constructor_params and invalidate_kmac256_settings_constructor_params.
/// Act: invoke AdmitKmac256SettingsPayload::try_new and Kmac256Settings::try_new on each non-empty object.
/// Assert: both return Err(UnexpectedKeys { member: KdfIdentifier::Kmac256, unexpected_keys }) in ascending BTreeSet order and omit sentinel JSON values from Debug output.
#[test]
fn payload_and_settings_try_new_refuse_unexpected_keys_in_canonical_order() {
    // Arrange
    let cases = [
        (
            "default_invalidated_key",
            None,
            vec!["unexpected_setting".to_owned()],
        ),
        (
            "single_unexpected_key",
            Some(BTreeMap::from([(
                "domain_label".to_owned(),
                serde_json::Value::String("SENTINEL_SECRET_DOMAIN_VALUE".to_owned()),
            )])),
            vec!["domain_label".to_owned()],
        ),
        (
            "multi_unsorted_unexpected_keys",
            Some(BTreeMap::from([
                (
                    "z_custom".to_owned(),
                    serde_json::Value::String("SENTINEL_SECRET_Z".to_owned()),
                ),
                (
                    "a_secret".to_owned(),
                    serde_json::Value::String("SENTINEL_SECRET_A".to_owned()),
                ),
                (
                    "m_output_width".to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(512_u64)),
                ),
            ])),
            vec![
                "a_secret".to_owned(),
                "m_output_width".to_owned(),
                "z_custom".to_owned(),
            ],
        ),
    ];

    for (case_name, unexpected_entries, expected_ordered_keys) in cases {
        let corrupted_payload_doc = invalidate_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
                non_object_document: None,
                unexpected_entries: unexpected_entries.clone(),
            },
        );
        let corrupted_settings_doc = invalidate_kmac256_settings_constructor_params(
            Kmac256SettingsConstructorParamsCorruptions {
                non_object_document: None,
                unexpected_entries,
            },
        );
        let payload_params = build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides {
                document: Some(corrupted_payload_doc),
            },
        );
        let settings_params =
            build_kmac256_settings_constructor_params(Kmac256SettingsConstructorParamsOverrides {
                document: Some(corrupted_settings_doc),
            });

        // Act
        let payload_err = AdmitKmac256SettingsPayload::try_new(payload_params).unwrap_err();
        let settings_err = Kmac256Settings::try_new(settings_params).unwrap_err();

        // Assert
        let expected_set: BTreeSet<String> = expected_ordered_keys.iter().cloned().collect();
        let expected_refusal = Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            member: KdfIdentifier::Kmac256,
            unexpected_keys: expected_set,
        };
        assert_eq!(payload_err, expected_refusal, "{case_name}: payload error");
        assert_eq!(
            settings_err, expected_refusal,
            "{case_name}: settings error"
        );
        if let Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            unexpected_keys, ..
        } = &payload_err
        {
            let actual_order: Vec<String> = unexpected_keys.iter().cloned().collect();
            assert_eq!(
                actual_order, expected_ordered_keys,
                "{case_name}: key order"
            );
        }
        assert!(
            !format!("{payload_err:?}").contains("SENTINEL_SECRET"),
            "{case_name}: Debug leaked untrusted JSON value"
        );
    }
} // payload_and_settings_try_new_refuse_unexpected_keys_in_canonical_order

/// Covers: CR-05@v2, BRANCH-PAYLOAD-EMPTY-OBJECT-ADMITTED
/// Contract: AdmitKmac256SettingsPayload and Kmac256Settings admit an empty JSON object via try_new, agree with infallible from_empty_object and from_admitted_payload constructors, and project KdfIdentifier::Kmac256 and 0 declared settings.
/// Arrange: empty-object constructor params and typed infallible params built via settings test-support builders.
/// Act: invoke AdmitKmac256SettingsPayload::try_new, AdmitKmac256SettingsPayload::from_empty_object, Kmac256Settings::try_new, Kmac256Settings::from_admitted_payload, member(), and declared_setting_count().
/// Assert: try_new outcomes equal the infallible constructors and project KMAC256_MEMBER_IDENTIFIER (KdfIdentifier::Kmac256) and KMAC256_DECLARED_SETTING_COUNT (0).
#[test]
fn payload_and_settings_admit_empty_object_and_project_zero_setting_constants() {
    // Arrange
    let payload_params = build_admit_kmac256_settings_payload_constructor_params(
        AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
    );
    let empty_object_params = build_admit_kmac256_settings_empty_object_params(
        AdmitKmac256SettingsEmptyObjectParamsOverrides::default(),
    );
    let settings_params = build_kmac256_settings_constructor_params(
        Kmac256SettingsConstructorParamsOverrides::default(),
    );
    let admitted_params =
        build_kmac256_settings_admitted_params(Kmac256SettingsAdmittedParamsOverrides::default());

    // Act
    let admitted_payload = AdmitKmac256SettingsPayload::try_new(payload_params);
    let infallible_payload = AdmitKmac256SettingsPayload::from_empty_object(empty_object_params);
    let admitted_settings = Kmac256Settings::try_new(settings_params);
    let infallible_settings = Kmac256Settings::from_admitted_payload(admitted_params);

    // Assert
    assert_eq!(admitted_payload, Ok(infallible_payload));
    assert_eq!(admitted_settings, Ok(infallible_settings));
    assert_eq!(KMAC256_MEMBER_IDENTIFIER, KdfIdentifier::Kmac256);
    assert_eq!(KMAC256_DECLARED_SETTING_COUNT, 0_usize);
    assert_eq!(Kmac256Settings::MEMBER, KdfIdentifier::Kmac256);
    assert_eq!(Kmac256Settings::DECLARED_SETTING_COUNT, 0_usize);
    assert_eq!(infallible_settings.member(), KdfIdentifier::Kmac256);
    assert_eq!(infallible_settings.declared_setting_count(), 0_usize);
} // payload_and_settings_admit_empty_object_and_project_zero_setting_constants

/// Covers: CR-05@v2, BRANCH-ADMIT-SETTINGS-NON-OBJECT@v2
/// Contract: admit_kmac256_settings narrows untrusted JSON payloads at entry ahead of member dispatch and refuses Null, Bool, Number, String, and Array documents with NonObjectDocument.
/// Arrange: fieldless deps, both Kmac256 and Blake3Keyed member params, and all five non-object JSON payloads produced via invalidate_admit_kmac256_settings_payload_constructor_params.
/// Act: invoke admit_kmac256_settings on every (member, non-object JSON) combination.
/// Assert: every call returns Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument { member: KdfIdentifier::Kmac256, actual_kind }), proving entry narrowing precedes member comparison.
#[test]
fn admit_kmac256_settings_refuses_non_object_payloads_before_member_dispatch() {
    // Arrange
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let non_object_cases = [
        (
            "null",
            serde_json::Value::Null,
            Kmac256SettingsJsonKind::Null,
        ),
        (
            "bool",
            serde_json::Value::Bool(true),
            Kmac256SettingsJsonKind::Bool,
        ),
        (
            "number",
            serde_json::Value::Number(serde_json::Number::from(1_u64)),
            Kmac256SettingsJsonKind::Number,
        ),
        (
            "string",
            serde_json::Value::String("kmac256".to_owned()),
            Kmac256SettingsJsonKind::String,
        ),
        (
            "array",
            serde_json::Value::Array(Vec::new()),
            Kmac256SettingsJsonKind::Array,
        ),
    ];

    for member in KdfIdentifier::ALL {
        let params = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
            member: Some(member),
        });
        for (case_name, non_object_value, expected_kind) in &non_object_cases {
            let raw_payload = invalidate_admit_kmac256_settings_payload_constructor_params(
                AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
                    non_object_document: Some(non_object_value.clone()),
                    unexpected_entries: None,
                },
            );

            // Act
            let outcome = admit_kmac256_settings(&deps, params, raw_payload);

            // Assert
            assert_eq!(
                outcome,
                Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument {
                    member: KdfIdentifier::Kmac256,
                    actual_kind: *expected_kind,
                }),
                "member={}, kind={case_name}",
                member.name()
            );
        }
    }
} // admit_kmac256_settings_refuses_non_object_payloads_before_member_dispatch

/// Covers: CR-05@v2, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS@v2
/// Contract: admit_kmac256_settings refuses non-empty JSON objects at entry ahead of member dispatch with UnexpectedKeys carrying canonically ordered key names and zero raw JSON values.
/// Arrange: fieldless deps, both Kmac256 and Blake3Keyed member params, and a corrupted JSON object containing extra keys with sentinel secret values produced via invalidate_admit_kmac256_settings_payload_constructor_params.
/// Act: invoke admit_kmac256_settings for both member identifiers with the non-empty JSON object.
/// Assert: both calls return Err(UnexpectedKeys { member: KdfIdentifier::Kmac256, unexpected_keys }) in canonical key order without retaining sentinel JSON values.
#[test]
fn admit_kmac256_settings_refuses_extra_configuration_keys() {
    // Arrange
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let raw_payload = invalidate_admit_kmac256_settings_payload_constructor_params(
        AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
            non_object_document: None,
            unexpected_entries: Some(BTreeMap::from([
                (
                    "zeta_key_material".to_owned(),
                    serde_json::Value::String("SENTINEL_RAW_KEY_BYTES".to_owned()),
                ),
                (
                    "alpha_customization".to_owned(),
                    serde_json::Value::String("SENTINEL_CUSTOMIZATION".to_owned()),
                ),
            ])),
        },
    );

    for member in KdfIdentifier::ALL {
        let params = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
            member: Some(member),
        });

        // Act
        let outcome = admit_kmac256_settings(&deps, params, raw_payload.clone());

        // Assert
        let expected_ordered_keys = vec![
            "alpha_customization".to_owned(),
            "zeta_key_material".to_owned(),
        ];
        let expected_keys: BTreeSet<String> = expected_ordered_keys.iter().cloned().collect();
        assert_eq!(
            outcome,
            Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
                member: KdfIdentifier::Kmac256,
                unexpected_keys: expected_keys,
            }),
            "member={}",
            member.name()
        );
        if let Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            unexpected_keys, ..
        }) = &outcome
        {
            let actual_order: Vec<String> = unexpected_keys.iter().cloned().collect();
            assert_eq!(
                actual_order,
                expected_ordered_keys,
                "member={}: key order",
                member.name()
            );
        }
        assert!(
            !format!("{outcome:?}").contains("SENTINEL_"),
            "member={}: Debug leaked sentinel value",
            member.name()
        );
    }
} // admit_kmac256_settings_refuses_extra_configuration_keys

/// Covers: CR-05@v2, BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH@v2
/// Contract: when payload narrows to AdmitKmac256SettingsPayload ({}) and params.member is KdfIdentifier::Blake3Keyed, admit_kmac256_settings fails closed with MemberMismatch.
/// Arrange: fieldless deps, AdmitKmac256SettingsParams overridden to KdfIdentifier::Blake3Keyed, and an empty JSON object ({}).
/// Act: invoke admit_kmac256_settings(&deps, params, empty_object).
/// Assert: returns Err(Kmac256SettingsConfigurationRefusal::MemberMismatch { expected_member: KdfIdentifier::Kmac256, actual_member: KdfIdentifier::Blake3Keyed }).
#[test]
fn admit_kmac256_settings_refuses_mismatched_blake3_keyed_member() {
    // Arrange
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let params = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
    });
    let empty_object = build_admit_kmac256_settings_payload_constructor_params(
        AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
    )
    .document;

    // Act
    let outcome = admit_kmac256_settings(&deps, params, empty_object);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            actual_member: KdfIdentifier::Blake3Keyed,
        })
    );
} // admit_kmac256_settings_refuses_mismatched_blake3_keyed_member

/// Covers: CR-05@v2, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT@v2
/// Contract: when payload narrows to AdmitKmac256SettingsPayload ({}) and params.member is KdfIdentifier::Kmac256, admit_kmac256_settings returns Ok(AdmitKmac256SettingsSuccessReturn) with zero declared settings and conforms to AdmitKmac256SettingsFn.
/// Arrange: fieldless deps, default KdfIdentifier::Kmac256 params, an empty JSON object ({}), and AdmitKmac256SettingsFn function pointers for admit_kmac256_settings and mock_admit_kmac256_settings.
/// Act: invoke admit_kmac256_settings and mock_admit_kmac256_settings through AdmitKmac256SettingsFn.
/// Assert: returns Ok(build_admit_kmac256_settings_success_return(default)) with member() == KdfIdentifier::Kmac256 and declared_setting_count() == 0, matching mock_admit_kmac256_settings.
#[test]
fn admit_kmac256_settings_admits_empty_object_for_kmac256_member() {
    // Arrange
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let params =
        build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides::default());
    let production_fn: AdmitKmac256SettingsFn = admit_kmac256_settings;
    let mock_fn: AdmitKmac256SettingsFn = mock_admit_kmac256_settings;

    // Act
    let outcome = production_fn(
        &deps,
        params,
        build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
        )
        .document,
    );
    let mock_outcome = mock_fn(
        &deps,
        params,
        build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
        )
        .document,
    );

    // Assert
    let expected = build_admit_kmac256_settings_success_return(
        AdmitKmac256SettingsSuccessReturnOverrides::default(),
    );
    assert_eq!(outcome, Ok(expected));
    assert_eq!(mock_outcome, Ok(expected));
    let admitted = outcome.unwrap();
    assert_eq!(admitted.settings.member(), KdfIdentifier::Kmac256);
    assert_eq!(admitted.settings.declared_setting_count(), 0_usize);
} // admit_kmac256_settings_admits_empty_object_for_kmac256_member
