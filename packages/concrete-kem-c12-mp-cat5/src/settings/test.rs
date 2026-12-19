//! Unit tests proving closed domain and JSON value-kind identifiers and `C12MpCat5Settings::try_new` construction and accessors in [`super`].

use std::collections::BTreeSet;

use kem_port::declaration::KemIdentifier;

use super::{
    C12_MP_CAT5_DECLARED_SETTING_COUNT, C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings,
    C12MpCat5SettingsConfigurationError, C12MpCat5SettingsConstructorParamsCorruptions,
    C12MpCat5SettingsConstructorParamsOverrides, C12MpCat5SettingsDomain,
    C12MpCat5SettingsJsonValueKind, MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS,
    build_c12_mp_cat5_settings, build_c12_mp_cat5_settings_constructor_params,
    invalidate_c12_mp_cat5_settings_constructor_params,
};

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-SPELLING
/// Contract: every closed variant of C12MpCat5SettingsDomain and C12MpCat5SettingsJsonValueKind maps to its distinct canonical lowercase snake-case spelling.
/// Arrange: explicit expected (variant, spelling) tables for C12MpCat5SettingsDomain and C12MpCat5SettingsJsonValueKind.
/// Act: evaluate name(self) across every variant in ALL for both closed identifier types.
/// Assert: ALL matches the declared variant sequences, each variant returns its exact expected spelling, and every spelling set has full distinct cardinality.
#[test]
fn domain_and_json_value_kind_spellings_are_distinct_and_canonical() {
    // Arrange
    let expected_domains = [
        (C12MpCat5SettingsDomain::Domain, "domain"),
        (C12MpCat5SettingsDomain::JsonValueKind, "json_value_kind"),
    ];
    let expected_kinds = [
        (C12MpCat5SettingsJsonValueKind::Null, "null"),
        (C12MpCat5SettingsJsonValueKind::Bool, "bool"),
        (C12MpCat5SettingsJsonValueKind::Number, "number"),
        (C12MpCat5SettingsJsonValueKind::Text, "text"),
        (C12MpCat5SettingsJsonValueKind::Array, "array"),
        (C12MpCat5SettingsJsonValueKind::Object, "object"),
    ];

    // Act
    let actual_domains: Vec<(&'static str, C12MpCat5SettingsDomain)> = C12MpCat5SettingsDomain::ALL
        .into_iter()
        .map(|variant| (variant.name(), variant))
        .collect();
    let actual_kinds: Vec<(&'static str, C12MpCat5SettingsJsonValueKind)> =
        C12MpCat5SettingsJsonValueKind::ALL
            .into_iter()
            .map(|variant| (variant.name(), variant))
            .collect();

    // Assert
    assert_eq!(actual_domains.len(), expected_domains.len());
    for ((actual_name, actual_variant), (expected_variant, expected_name)) in
        actual_domains.iter().zip(expected_domains.iter())
    {
        assert_eq!(actual_variant, expected_variant);
        assert_eq!(actual_name, expected_name);
    }
    let distinct_domain_names: BTreeSet<&'static str> =
        actual_domains.iter().map(|(name, _)| *name).collect();
    assert_eq!(distinct_domain_names.len(), expected_domains.len());

    assert_eq!(actual_kinds.len(), expected_kinds.len());
    for ((actual_name, actual_variant), (expected_variant, expected_name)) in
        actual_kinds.iter().zip(expected_kinds.iter())
    {
        assert_eq!(actual_variant, expected_variant);
        assert_eq!(actual_name, expected_name);
    }
    let distinct_kind_names: BTreeSet<&'static str> =
        actual_kinds.iter().map(|(name, _)| *name).collect();
    assert_eq!(distinct_kind_names.len(), expected_kinds.len());
} // domain_and_json_value_kind_spellings_are_distinct_and_canonical

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: boundary try_from_name and TryFrom<&str> admit every declared lowercase snake-case spelling on C12MpCat5SettingsDomain and C12MpCat5SettingsJsonValueKind.
/// Arrange: independent literal (spelling, expected_variant) tables for C12MpCat5SettingsDomain and C12MpCat5SettingsJsonValueKind.
/// Act: admit each spelling through both try_from_name and TryFrom<&str>.
/// Assert: every declared spelling resolves to Ok(expected_variant) through both entrypoints.
#[test]
fn domain_and_json_value_kind_admit_every_known_name_via_method_and_try_from() {
    // Arrange
    let domain_cases = [
        ("domain", C12MpCat5SettingsDomain::Domain),
        ("json_value_kind", C12MpCat5SettingsDomain::JsonValueKind),
    ];
    let kind_cases = [
        ("null", C12MpCat5SettingsJsonValueKind::Null),
        ("bool", C12MpCat5SettingsJsonValueKind::Bool),
        ("number", C12MpCat5SettingsJsonValueKind::Number),
        ("text", C12MpCat5SettingsJsonValueKind::Text),
        ("array", C12MpCat5SettingsJsonValueKind::Array),
        ("object", C12MpCat5SettingsJsonValueKind::Object),
    ];

    // Act & Assert
    for (spelling, expected) in domain_cases {
        // Act
        let via_method = C12MpCat5SettingsDomain::try_from_name(spelling);
        let via_trait = C12MpCat5SettingsDomain::try_from(spelling);

        // Assert
        assert_eq!(via_method, Ok(expected), "domain try_from_name({spelling})");
        assert_eq!(via_trait, Ok(expected), "domain try_from({spelling})");
    }
    for (spelling, expected) in kind_cases {
        // Act
        let via_method = C12MpCat5SettingsJsonValueKind::try_from_name(spelling);
        let via_trait = C12MpCat5SettingsJsonValueKind::try_from(spelling);

        // Assert
        assert_eq!(via_method, Ok(expected), "kind try_from_name({spelling})");
        assert_eq!(via_trait, Ok(expected), "kind try_from({spelling})");
    }
} // domain_and_json_value_kind_admit_every_known_name_via_method_and_try_from

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: boundary try_from_name and TryFrom<&str> refuse every unrecognized spelling under the target enum's C12MpCat5SettingsDomain.
/// Arrange: tables of unrecognized spellings including empty text, uppercase variants, and foreign spellings for both closed identifier types.
/// Act: evaluate try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: every call fails closed with UnknownIdentifierName carrying the exact domain and unrecognized_name.
#[test]
fn domain_and_json_value_kind_refuse_unknown_names_with_typed_domain_errors() {
    // Arrange
    let invalid_domain_names = ["", "Domain", "JSON_VALUE_KIND", "object", "kem_identifier"];
    let invalid_kind_names = ["", "Null", "OBJECT", "string", "integer", "domain"];

    // Act & Assert
    for bad_name in invalid_domain_names {
        // Act
        let via_method = C12MpCat5SettingsDomain::try_from_name(bad_name);
        let via_trait = C12MpCat5SettingsDomain::try_from(bad_name);
        let expected_error = Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName {
            domain: C12MpCat5SettingsDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        });

        // Assert
        assert_eq!(
            via_method, expected_error,
            "domain try_from_name({bad_name})"
        );
        assert_eq!(via_trait, expected_error, "domain try_from({bad_name})");
    }
    for bad_name in invalid_kind_names {
        // Act
        let via_method = C12MpCat5SettingsJsonValueKind::try_from_name(bad_name);
        let via_trait = C12MpCat5SettingsJsonValueKind::try_from(bad_name);
        let expected_error = Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName {
            domain: C12MpCat5SettingsDomain::JsonValueKind,
            unrecognized_name: bad_name.to_owned(),
        });

        // Assert
        assert_eq!(via_method, expected_error, "kind try_from_name({bad_name})");
        assert_eq!(via_trait, expected_error, "kind try_from({bad_name})");
    }
} // domain_and_json_value_kind_refuse_unknown_names_with_typed_domain_errors

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE
/// Contract: wire_code(self) maps every closed variant of C12MpCat5SettingsDomain (1..=2) and C12MpCat5SettingsJsonValueKind (1..=6) to a distinct nonzero u8 code reserving 0_u8.
/// Arrange: independent literal (variant, expected_code) tables for both closed identifier types.
/// Act: evaluate wire_code(self) across every variant in ALL.
/// Assert: every variant returns its exact expected nonzero u8 code, all codes are distinct, and 0_u8 never appears.
#[test]
fn domain_and_json_value_kind_wire_codes_are_distinct_nonzero_and_ascending() {
    // Arrange
    let expected_domains = [
        (C12MpCat5SettingsDomain::Domain, 1_u8),
        (C12MpCat5SettingsDomain::JsonValueKind, 2_u8),
    ];
    let expected_kinds = [
        (C12MpCat5SettingsJsonValueKind::Null, 1_u8),
        (C12MpCat5SettingsJsonValueKind::Bool, 2_u8),
        (C12MpCat5SettingsJsonValueKind::Number, 3_u8),
        (C12MpCat5SettingsJsonValueKind::Text, 4_u8),
        (C12MpCat5SettingsJsonValueKind::Array, 5_u8),
        (C12MpCat5SettingsJsonValueKind::Object, 6_u8),
    ];

    // Act
    let domain_codes: Vec<u8> = C12MpCat5SettingsDomain::ALL
        .into_iter()
        .map(C12MpCat5SettingsDomain::wire_code)
        .collect();
    let kind_codes: Vec<u8> = C12MpCat5SettingsJsonValueKind::ALL
        .into_iter()
        .map(C12MpCat5SettingsJsonValueKind::wire_code)
        .collect();

    // Assert
    for ((variant, expected_code), actual_code) in expected_domains
        .into_iter()
        .zip(domain_codes.iter().copied())
    {
        assert_ne!(actual_code, 0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(actual_code, expected_code);
    }
    let distinct_domain_codes: BTreeSet<u8> = domain_codes.into_iter().collect();
    assert_eq!(distinct_domain_codes.len(), expected_domains.len());

    for ((variant, expected_code), actual_code) in
        expected_kinds.into_iter().zip(kind_codes.iter().copied())
    {
        assert_ne!(actual_code, 0_u8);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(actual_code, expected_code);
    }
    let distinct_kind_codes: BTreeSet<u8> = kind_codes.into_iter().collect();
    assert_eq!(distinct_kind_codes.len(), expected_kinds.len());
} // domain_and_json_value_kind_wire_codes_are_distinct_nonzero_and_ascending

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> admit every declared nonzero wire code on C12MpCat5SettingsDomain and C12MpCat5SettingsJsonValueKind.
/// Arrange: independent literal (wire_code, expected_variant) tables for both closed identifier types.
/// Act: evaluate try_from_wire_code and TryFrom<u8> on each declared wire code.
/// Assert: every declared wire code returns Ok(expected_variant) through both entrypoints.
#[test]
fn domain_and_json_value_kind_admit_every_known_wire_code_via_method_and_try_from() {
    // Arrange
    let domain_cases = [
        (1_u8, C12MpCat5SettingsDomain::Domain),
        (2_u8, C12MpCat5SettingsDomain::JsonValueKind),
    ];
    let kind_cases = [
        (1_u8, C12MpCat5SettingsJsonValueKind::Null),
        (2_u8, C12MpCat5SettingsJsonValueKind::Bool),
        (3_u8, C12MpCat5SettingsJsonValueKind::Number),
        (4_u8, C12MpCat5SettingsJsonValueKind::Text),
        (5_u8, C12MpCat5SettingsJsonValueKind::Array),
        (6_u8, C12MpCat5SettingsJsonValueKind::Object),
    ];

    // Act & Assert
    for (code, expected) in domain_cases {
        // Act
        let via_method = C12MpCat5SettingsDomain::try_from_wire_code(code);
        let via_trait = C12MpCat5SettingsDomain::try_from(code);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected),
            "domain try_from_wire_code({code})"
        );
        assert_eq!(via_trait, Ok(expected), "domain try_from({code})");
    }
    for (code, expected) in kind_cases {
        // Act
        let via_method = C12MpCat5SettingsJsonValueKind::try_from_wire_code(code);
        let via_trait = C12MpCat5SettingsJsonValueKind::try_from(code);

        // Assert
        assert_eq!(via_method, Ok(expected), "kind try_from_wire_code({code})");
        assert_eq!(via_trait, Ok(expected), "kind try_from({code})");
    }
} // domain_and_json_value_kind_admit_every_known_wire_code_via_method_and_try_from

/// Covers: CR-08, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> refuse reserved 0_u8 and out-of-range u8 wire codes under the target enum's C12MpCat5SettingsDomain.
/// Arrange: invalid wire codes [0_u8, 3_u8, 255_u8] for C12MpCat5SettingsDomain and [0_u8, 7_u8, 255_u8] for C12MpCat5SettingsJsonValueKind.
/// Act: evaluate try_from_wire_code and TryFrom<u8> on each invalid code.
/// Assert: every call fails closed with UnknownWireCode carrying the exact domain and wire_code.
#[test]
fn domain_and_json_value_kind_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let invalid_domain_codes = [0_u8, 3_u8, 255_u8];
    let invalid_kind_codes = [0_u8, 7_u8, 255_u8];

    // Act & Assert
    for bad_code in invalid_domain_codes {
        // Act
        let via_method = C12MpCat5SettingsDomain::try_from_wire_code(bad_code);
        let via_trait = C12MpCat5SettingsDomain::try_from(bad_code);
        let expected_error = Err(C12MpCat5SettingsConfigurationError::UnknownWireCode {
            domain: C12MpCat5SettingsDomain::Domain,
            wire_code: bad_code,
        });

        // Assert
        assert_eq!(
            via_method, expected_error,
            "domain try_from_wire_code({bad_code})"
        );
        assert_eq!(via_trait, expected_error, "domain try_from({bad_code})");
    }
    for bad_code in invalid_kind_codes {
        // Act
        let via_method = C12MpCat5SettingsJsonValueKind::try_from_wire_code(bad_code);
        let via_trait = C12MpCat5SettingsJsonValueKind::try_from(bad_code);
        let expected_error = Err(C12MpCat5SettingsConfigurationError::UnknownWireCode {
            domain: C12MpCat5SettingsDomain::JsonValueKind,
            wire_code: bad_code,
        });

        // Assert
        assert_eq!(
            via_method, expected_error,
            "kind try_from_wire_code({bad_code})"
        );
        assert_eq!(via_trait, expected_error, "kind try_from({bad_code})");
    }
} // domain_and_json_value_kind_refuse_zero_and_out_of_range_wire_codes

/// Covers: CR-08, BRANCH-JSON-VALUE-KIND-CLASSIFY
/// Contract: C12MpCat5SettingsJsonValueKind::from_json_value classifies all six serde_json::Value variants onto their matching closed identifier variants.
/// Arrange: one sample serde_json::Value per JSON variant paired with its expected C12MpCat5SettingsJsonValueKind.
/// Act: evaluate C12MpCat5SettingsJsonValueKind::from_json_value on each sample value.
/// Assert: every JSON value maps to its exact expected C12MpCat5SettingsJsonValueKind variant.
#[test]
fn json_value_kind_classifies_every_serde_json_value_variant() {
    // Arrange
    let cases = [
        (
            "null",
            serde_json::Value::Null,
            C12MpCat5SettingsJsonValueKind::Null,
        ),
        (
            "bool",
            serde_json::Value::Bool(false),
            C12MpCat5SettingsJsonValueKind::Bool,
        ),
        (
            "number",
            serde_json::json!(12289),
            C12MpCat5SettingsJsonValueKind::Number,
        ),
        (
            "text",
            serde_json::Value::String(String::from("untrusted")),
            C12MpCat5SettingsJsonValueKind::Text,
        ),
        (
            "array",
            serde_json::json!([{}]),
            C12MpCat5SettingsJsonValueKind::Array,
        ),
        (
            "object",
            serde_json::json!({}),
            C12MpCat5SettingsJsonValueKind::Object,
        ),
    ];

    // Act & Assert
    for (label, value, expected_kind) in cases {
        // Act
        let classified = C12MpCat5SettingsJsonValueKind::from_json_value(&value);

        // Assert
        assert_eq!(classified, expected_kind, "from_json_value({label})");
    }
} // json_value_kind_classifies_every_serde_json_value_variant

/// Covers: CR-08, BRANCH-TRY-NEW-REFUSE-MEMBER-IDENTIFIER-MISMATCH
/// Contract: C12MpCat5Settings::try_new refuses every foreign KemIdentifier variant ahead of inspecting raw_document.
/// Arrange: every KemIdentifier != C12MpCat5 paired with both a valid empty JSON object and a corrupted non-object Null document.
/// Act: invoke C12MpCat5Settings::try_new on each foreign member pair.
/// Assert: every call returns Err(MemberIdentifierMismatch { expected: C12MpCat5, actual: foreign_member }).
#[test]
fn try_new_refuses_foreign_kem_member_identifiers_before_document_inspection() {
    // Arrange
    let foreign_members: Vec<KemIdentifier> = KemIdentifier::ALL
        .into_iter()
        .filter(|member| *member != C12_MP_CAT5_MEMBER_IDENTIFIER)
        .collect();

    // Act & Assert
    assert!(!foreign_members.is_empty());
    for foreign_member in foreign_members {
        // Arrange
        let empty_object_params = build_c12_mp_cat5_settings_constructor_params(
            C12MpCat5SettingsConstructorParamsOverrides {
                expected_member: Some(foreign_member),
                ..Default::default()
            },
        );
        let non_object_params = build_c12_mp_cat5_settings_constructor_params(
            C12MpCat5SettingsConstructorParamsOverrides {
                expected_member: Some(foreign_member),
                raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                    C12MpCat5SettingsConstructorParamsCorruptions {
                        raw_document: Some(serde_json::Value::Null),
                        ..Default::default()
                    },
                )),
            },
        );
        let expected_refusal = Err(
            C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch {
                expected: KemIdentifier::C12MpCat5,
                actual: foreign_member,
            },
        );

        // Act
        let empty_object_result = C12MpCat5Settings::try_new(empty_object_params);
        let non_object_result = C12MpCat5Settings::try_new(non_object_params);

        // Assert
        assert_eq!(empty_object_result, expected_refusal);
        assert_eq!(non_object_result, expected_refusal);
    }
} // try_new_refuses_foreign_kem_member_identifiers_before_document_inspection

/// Covers: CR-08, BRANCH-TRY-NEW-REFUSE-NON-OBJECT-DOCUMENT
/// Contract: C12MpCat5Settings::try_new refuses Null, Bool, Number, String, and Array documents closed without healing them to {}.
/// Arrange: corrupted constructor-params fixtures across all five non-object JSON value kinds for KemIdentifier::C12MpCat5.
/// Act: invoke C12MpCat5Settings::try_new on each non-object document.
/// Assert: every call returns Err(NonObjectDocument { member: C12MpCat5, expected_kind: Object, actual_kind }).
#[test]
fn try_new_refuses_every_non_object_json_document_without_default_healing() {
    // Arrange
    let non_object_cases = [
        (
            "null",
            serde_json::Value::Null,
            C12MpCat5SettingsJsonValueKind::Null,
        ),
        (
            "bool",
            serde_json::Value::Bool(true),
            C12MpCat5SettingsJsonValueKind::Bool,
        ),
        (
            "number",
            serde_json::json!(0),
            C12MpCat5SettingsJsonValueKind::Number,
        ),
        (
            "text",
            serde_json::Value::String(String::from("{}")),
            C12MpCat5SettingsJsonValueKind::Text,
        ),
        (
            "array",
            serde_json::json!([]),
            C12MpCat5SettingsJsonValueKind::Array,
        ),
    ];

    // Act & Assert
    for (label, bad_doc, expected_actual_kind) in non_object_cases {
        // Arrange
        let params = build_c12_mp_cat5_settings_constructor_params(
            C12MpCat5SettingsConstructorParamsOverrides {
                raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                    C12MpCat5SettingsConstructorParamsCorruptions {
                        raw_document: Some(bad_doc),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );

        // Act
        let outcome = C12MpCat5Settings::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(C12MpCat5SettingsConfigurationError::NonObjectDocument {
                member: KemIdentifier::C12MpCat5,
                expected_kind: C12MpCat5SettingsJsonValueKind::Object,
                actual_kind: expected_actual_kind,
            }),
            "try_new non-object({label})"
        );
    }
} // try_new_refuses_every_non_object_json_document_without_default_healing

/// Covers: CR-08, BRANCH-TRY-NEW-REFUSE-UNEXPECTED-KEYS
/// Contract: C12MpCat5Settings::try_new refuses non-empty JSON objects, preserving exact unexpected_key_count while capping reported_keys to the 16 lexicographically smallest keys.
/// Arrange: a 2-key corrupted settings document and a 20-key reverse-inserted corrupted settings document exceeding MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS.
/// Act: invoke C12MpCat5Settings::try_new on both non-empty object fixtures.
/// Assert: the 2-key document reports count 2 and both sorted keys; the 20-key document reports count 20 and strictly the 16 lexicographically smallest keys key_00..=key_15.
#[test]
fn try_new_refuses_unexpected_keys_and_bounds_reported_keys_to_sixteen_smallest() {
    // Arrange
    let mut two_keys = serde_json::Map::new();
    two_keys.insert(String::from("sigma"), serde_json::json!("secret_width"));
    two_keys.insert(String::from("modulus_p"), serde_json::json!(12289));
    let two_key_params = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    unexpected_keys: Some(two_keys),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let mut twenty_keys = serde_json::Map::new();
    for index in (0_u8..20_u8).rev() {
        twenty_keys.insert(format!("key_{index:02}"), serde_json::json!(index));
    }
    let twenty_key_params = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    unexpected_keys: Some(twenty_keys),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let expected_sixteen_smallest: BTreeSet<String> = (0_u8..16_u8)
        .map(|index| format!("key_{index:02}"))
        .collect();

    // Act
    let two_key_outcome = C12MpCat5Settings::try_new(two_key_params);
    let twenty_key_outcome = C12MpCat5Settings::try_new(twenty_key_params);

    // Assert
    assert_eq!(
        two_key_outcome,
        Err(
            C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                member: KemIdentifier::C12MpCat5,
                unexpected_key_count: 2,
                reported_keys: BTreeSet::from([String::from("modulus_p"), String::from("sigma"),]),
            }
        )
    );
    assert_eq!(
        expected_sixteen_smallest.len(),
        MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS
    );
    assert_eq!(
        twenty_key_outcome,
        Err(
            C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                member: KemIdentifier::C12MpCat5,
                unexpected_key_count: 20,
                reported_keys: expected_sixteen_smallest,
            }
        )
    );
} // try_new_refuses_unexpected_keys_and_bounds_reported_keys_to_sixteen_smallest

/// Covers: CR-08, BRANCH-TRY-NEW-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-ACCESSORS-AND-CANONICAL-JSON
/// Contract: C12MpCat5Settings::try_new admits an empty JSON object for KemIdentifier::C12MpCat5 and exposes member_identifier, declared_setting_count, and to_canonical_json_object.
/// Arrange: valid default C12MpCat5SettingsConstructorParams carrying KemIdentifier::C12MpCat5 and {}.
/// Act: invoke C12MpCat5Settings::try_new and query all three accessors on the admitted settings value.
/// Assert: try_new returns Ok matching build_c12_mp_cat5_settings, member_identifier is C12MpCat5, declared_setting_count is 0, and to_canonical_json_object is an empty JSON object.
#[test]
fn try_new_admits_empty_object_and_exposes_canonical_zero_setting_accessors() {
    // Arrange
    let params = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides::default(),
    );
    let expected =
        build_c12_mp_cat5_settings(C12MpCat5SettingsConstructorParamsOverrides::default());

    // Act
    let outcome = C12MpCat5Settings::try_new(params);
    let admitted = outcome
        .as_ref()
        .expect("empty JSON object must be admitted");
    let member_identifier = admitted.member_identifier();
    let declared_setting_count = admitted.declared_setting_count();
    let canonical_json_object = admitted.to_canonical_json_object();

    // Assert
    assert_eq!(outcome, Ok(expected));
    assert_eq!(member_identifier, C12_MP_CAT5_MEMBER_IDENTIFIER);
    assert_eq!(member_identifier, KemIdentifier::C12MpCat5);
    assert_eq!(declared_setting_count, C12_MP_CAT5_DECLARED_SETTING_COUNT);
    assert_eq!(declared_setting_count, 0_usize);
    assert_eq!(
        canonical_json_object,
        serde_json::Value::Object(serde_json::Map::new())
    );
} // try_new_admits_empty_object_and_exposes_canonical_zero_setting_accessors
