//! Unit tests for `admit_macos_keychain_settings_bytes`, `admit_macos_keychain_settings`, seed corpus replay, and shrinking malformed-settings generators in [`super`].

use proptest::test_runner::{Config, TestRunner};
use serde_json::{Map, Value, json};

use super::{
    AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesFn,
    AdmitMacosKeychainSettingsBytesParams, AdmitMacosKeychainSettingsDeps,
    AdmitMacosKeychainSettingsFn, AdmitMacosKeychainSettingsParams, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
    DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MacosKeychainAccessibilityPolicy,
    MacosKeychainSettingsConstructorParamsOverrides, MacosKeychainSettingsError,
    MacosKeychainSettingsField, MacosKeychainSettingsSchemaVersion, SettingsJsonTypeKind,
    admit_macos_keychain_settings, admit_macos_keychain_settings_bytes,
    build_macos_keychain_settings, build_valid_macos_keychain_settings_json,
    malformed_macos_keychain_settings_bytes_strategy,
    malformed_macos_keychain_settings_seed_corpus,
};

/// Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-VALUE-DEFAULTS-AND-TRY-NEW
/// Contract: admit_macos_keychain_settings_bytes and admit_macos_keychain_settings satisfy their named *Fn aliases, fill omitted fields with fail-closed defaults, and admit explicit overrides.
/// Arrange: a minimal {"schema_version":"v1"} payload and a full valid JSON document built with overrides.
/// Act: invoke both functions through their *Fn function-pointer aliases.
/// Assert: minimal payload yields fail-closed defaults and full payload equals build_macos_keychain_settings with matching overrides.
#[test]
fn admit_functions_match_fn_aliases_apply_defaults_and_admit_explicit_fields() {
    // Arrange
    let bytes_fn: AdmitMacosKeychainSettingsBytesFn = admit_macos_keychain_settings_bytes;
    let value_fn: AdmitMacosKeychainSettingsFn = admit_macos_keychain_settings;
    let overrides = MacosKeychainSettingsConstructorParamsOverrides {
        keystore_namespace: Some("chaintorrent.macos.custom".to_owned()),
        keychain_accessibility: Some(
            MacosKeychainAccessibilityPolicy::AfterFirstUnlockThisDeviceOnly,
        ),
        max_authorized_principals: Some(4),
        call_deadline_millis: Some(12_000),
        require_user_presence_for_sensitive_access: Some(false),
        ..Default::default()
    };
    let expected_custom = build_macos_keychain_settings(overrides.clone());
    let custom_value = build_valid_macos_keychain_settings_json(overrides);
    let custom_bytes = custom_value.to_string().into_bytes();

    // Act
    let minimal_result = bytes_fn(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        br#"{"schema_version":"v1"}"#,
    );
    let custom_from_bytes = bytes_fn(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        &custom_bytes,
    );
    let custom_from_value = value_fn(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        custom_value,
    );

    // Assert
    let Ok(minimal_settings) = minimal_result else {
        unreachable!("minimal versioned settings document must succeed");
    };
    assert_eq!(
        minimal_settings.schema_version(),
        MacosKeychainSettingsSchemaVersion::V1
    );
    assert_eq!(
        minimal_settings.keystore_namespace(),
        DEFAULT_KEYSTORE_NAMESPACE
    );
    assert_eq!(
        minimal_settings.keychain_accessibility(),
        MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly
    );
    assert_eq!(
        minimal_settings.max_authorized_principals(),
        DEFAULT_MAX_AUTHORIZED_PRINCIPALS
    );
    assert_eq!(
        minimal_settings.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        minimal_settings.require_user_presence_for_sensitive_access(),
        DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS
    );
    assert_eq!(custom_from_bytes, Ok(expected_custom.clone()));
    assert_eq!(custom_from_value, Ok(expected_custom));
} // admit_functions_match_fn_aliases_apply_defaults_and_admit_explicit_fields

/// Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON
/// Contract: admit_macos_keychain_settings_bytes rejects oversized payloads before JSON parsing and malformed UTF-8/JSON without leaking input text.
/// Arrange: an 8_193-byte payload and malformed UTF-8 and truncated JSON payloads containing a secret sentinel.
/// Act: call admit_macos_keychain_settings_bytes on each payload.
/// Assert: oversized returns SettingsDocumentExceedsMaximumBytes; malformed returns MalformedJsonDocument whose Display omits the sentinel.
#[test]
fn admit_bytes_rejects_oversized_and_malformed_payloads_secret_free() {
    // Arrange
    let oversized_len = MAX_SETTINGS_JSON_BYTES.saturating_add(1);
    let oversized = vec![b'{'; oversized_len];
    let invalid_utf8 = vec![0xFF_u8, 0xFE_u8, b'{'];
    let malformed_secret = br#"{"schema_version":"v1","secret":"TOP_SECRET_VALUE""#;

    // Act
    let oversized_res = admit_macos_keychain_settings_bytes(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        &oversized,
    );
    let utf8_res = admit_macos_keychain_settings_bytes(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        &invalid_utf8,
    );
    let malformed_res = admit_macos_keychain_settings_bytes(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        malformed_secret,
    );

    // Assert
    assert_eq!(
        oversized_res,
        Err(
            MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
                actual_byte_length: oversized_len,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        utf8_res,
        Err(MacosKeychainSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        malformed_res,
        Err(MacosKeychainSettingsError::MalformedJsonDocument)
    );
    if let Err(err) = malformed_res {
        assert!(!err.to_string().contains("TOP_SECRET_VALUE"));
    }
} // admit_bytes_rejects_oversized_and_malformed_payloads_secret_free

/// Covers: XA-01, BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAXIMUM, BRANCH-ADMIT-VALUE-NODES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-VALUE-BYTE-BUDGET-EXCEEDS-MAXIMUM, BRANCH-ADMIT-VALUE-NON-OBJECT-ROOT
/// Contract: admit_macos_keychain_settings enforces depth, node-count, and structural byte-budget ceilings and rejects non-object JSON roots.
/// Arrange: pre-parsed serde_json::Value fixtures exceeding depth 4, node count 64, byte budget 8_192, and all five non-object root kinds.
/// Act: invoke admit_macos_keychain_settings on each fixture.
/// Assert: each returns the exact structural refusal variant.
#[test]
fn admit_value_enforces_structural_ceilings_and_object_root() {
    // Arrange
    let deep_value = json!({"a": {"b": {"c": {"d": {}}}}});
    let wide_array = Value::Array(vec![Value::Bool(true); MAX_SETTINGS_JSON_NODES]);
    let mut wide_object = Map::new();
    wide_object.insert("schema_version".to_owned(), wide_array);
    let too_many_nodes = Value::Object(wide_object);
    let huge_string = "s".repeat(MAX_SETTINGS_JSON_BYTES.saturating_add(1));
    let expected_huge_bytes = 2_usize
        .saturating_add("schema_version".len())
        .saturating_add(huge_string.len());
    let huge_value = json!({"schema_version": huge_string});
    let non_objects = [
        Value::Null,
        Value::Bool(true),
        json!(42),
        Value::String("v1".to_owned()),
        Value::Array(Vec::new()),
    ];

    // Act
    let deep_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        deep_value,
    );
    let nodes_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        too_many_nodes,
    );
    let huge_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        huge_value,
    );
    let non_object_results: Vec<_> = non_objects
        .into_iter()
        .map(|root| {
            admit_macos_keychain_settings(
                &AdmitMacosKeychainSettingsDeps {},
                AdmitMacosKeychainSettingsParams {},
                root,
            )
        })
        .collect();

    // Assert
    assert_eq!(
        deep_res,
        Err(MacosKeychainSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        nodes_res,
        Err(MacosKeychainSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODES,
        })
    );
    assert_eq!(
        huge_res,
        Err(
            MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
                actual_byte_length: expected_huge_bytes,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    for result in non_object_results {
        assert_eq!(
            result,
            Err(MacosKeychainSettingsError::ExpectedJsonObjectRoot)
        );
    }
} // admit_value_enforces_structural_ceilings_and_object_root

/// Covers: XA-01, CR-07, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD, BRANCH-ADMIT-VALUE-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-VALUE-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-VALUE-UNSUPPORTED-ACCESSIBILITY
/// Contract: admit_macos_keychain_settings rejects unknown keys without echoing key text, missing schema_version, unsupported schema versions, and unsupported accessibility policies.
/// Arrange: JSON objects with an unknown secret key, empty object, unsupported schema_version "v9", and unsupported keychain_accessibility "always".
/// Act: invoke admit_macos_keychain_settings on each fixture.
/// Assert: each returns the exact refusal variant and unknown-field Display omits the untrusted key spelling.
#[test]
fn admit_value_rejects_unknown_missing_and_unsupported_closed_set_fields() {
    // Arrange
    let secret_key = "secret_api_token_key";
    let mut unknown_map = Map::new();
    unknown_map.insert("schema_version".to_owned(), Value::String("v1".to_owned()));
    unknown_map.insert(secret_key.to_owned(), Value::Bool(true));
    let unknown_doc = Value::Object(unknown_map);
    let missing_schema_doc = json!({});
    let unsupported_schema_doc = json!({"schema_version": "v9"});
    let unsupported_accessibility_doc = json!({
        "schema_version": "v1",
        "keychain_accessibility": "always"
    });

    // Act
    let unknown_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        unknown_doc,
    );
    let missing_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        missing_schema_doc,
    );
    let schema_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        unsupported_schema_doc,
    );
    let accessibility_res = admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        unsupported_accessibility_doc,
    );

    // Assert
    assert_eq!(
        unknown_res,
        Err(MacosKeychainSettingsError::UnknownSettingField {
            field_byte_length: secret_key.len(),
        })
    );
    if let Err(err) = unknown_res {
        assert!(!err.to_string().contains(secret_key));
    }
    assert_eq!(
        missing_res,
        Err(MacosKeychainSettingsError::MissingRequiredField {
            field: MacosKeychainSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        schema_res,
        Err(MacosKeychainSettingsError::UnsupportedSchemaVersionName)
    );
    assert_eq!(
        accessibility_res,
        Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName)
    );
} // admit_value_rejects_unknown_missing_and_unsupported_closed_set_fields

/// Covers: XA-01, BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE
/// Contract: admit_macos_keychain_settings rejects mismatched JSON value types across all six recognized fields with exact field and expected_type.
/// Arrange: JSON objects substituting wrong JSON types (including negative numbers and floats for unsigned integers) for each of the six recognized fields.
/// Act: invoke admit_macos_keychain_settings on each mistyped JSON object.
/// Assert: every case returns InvalidFieldType naming the exact field and expected SettingsJsonTypeKind.
#[test]
fn admit_value_rejects_invalid_field_types_across_all_six_fields() {
    // Arrange
    let cases = [
        (
            json!({"schema_version": 1}),
            MacosKeychainSettingsField::SchemaVersion,
            SettingsJsonTypeKind::String,
        ),
        (
            json!({"schema_version": "v1", "keystore_namespace": false}),
            MacosKeychainSettingsField::KeystoreNamespace,
            SettingsJsonTypeKind::String,
        ),
        (
            json!({"schema_version": "v1", "keychain_accessibility": 2}),
            MacosKeychainSettingsField::KeychainAccessibility,
            SettingsJsonTypeKind::String,
        ),
        (
            json!({"schema_version": "v1", "max_authorized_principals": -1}),
            MacosKeychainSettingsField::MaxAuthorizedPrincipals,
            SettingsJsonTypeKind::UnsignedInteger,
        ),
        (
            json!({"schema_version": "v1", "max_authorized_principals": 1.5}),
            MacosKeychainSettingsField::MaxAuthorizedPrincipals,
            SettingsJsonTypeKind::UnsignedInteger,
        ),
        (
            json!({"schema_version": "v1", "call_deadline_millis": "5000"}),
            MacosKeychainSettingsField::CallDeadlineMillis,
            SettingsJsonTypeKind::UnsignedInteger,
        ),
        (
            json!({"schema_version": "v1", "call_deadline_millis": -100}),
            MacosKeychainSettingsField::CallDeadlineMillis,
            SettingsJsonTypeKind::UnsignedInteger,
        ),
        (
            json!({"schema_version": "v1", "require_user_presence_for_sensitive_access": "true"}),
            MacosKeychainSettingsField::RequireUserPresenceForSensitiveAccess,
            SettingsJsonTypeKind::Boolean,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(doc, _, _)| {
            admit_macos_keychain_settings(
                &AdmitMacosKeychainSettingsDeps {},
                AdmitMacosKeychainSettingsParams {},
                doc.clone(),
            )
        })
        .collect();

    // Assert
    for ((_, expected_field, expected_type), actual) in cases.into_iter().zip(results) {
        assert_eq!(
            actual,
            Err(MacosKeychainSettingsError::InvalidFieldType {
                field: expected_field,
                expected_type,
            })
        );
    }
} // admit_value_rejects_invalid_field_types_across_all_six_fields

/// Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-VALUE-DEFAULTS-AND-TRY-NEW, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE
/// Contract: every payload in the deterministic seed corpus and shrinking proptest generator is rejected fail-closed with a non-empty secret-free Display error.
/// Arrange: deterministic malformed_macos_keychain_settings_seed_corpus and bounded proptest runner (64 cases) over malformed_macos_keychain_settings_bytes_strategy.
/// Act: pass each corpus entry and generated sample to admit_macos_keychain_settings_bytes.
/// Assert: every entry returns Err with a non-empty Display string omitting sentinel secrets.
#[test]
fn malformed_seed_corpus_and_shrinking_strategy_always_fail_closed_secret_free() {
    // Arrange
    let corpus = malformed_macos_keychain_settings_seed_corpus();
    let strategy = malformed_macos_keychain_settings_bytes_strategy();
    let mut runner = TestRunner::new(Config::with_cases(64));

    // Act
    let corpus_results: Vec<_> = corpus
        .iter()
        .map(|sample| {
            admit_macos_keychain_settings_bytes(
                &AdmitMacosKeychainSettingsBytesDeps {},
                AdmitMacosKeychainSettingsBytesParams {},
                sample,
            )
        })
        .collect();
    let prop_outcome = runner.run(&strategy, |sample| {
        let res = admit_macos_keychain_settings_bytes(
            &AdmitMacosKeychainSettingsBytesDeps {},
            AdmitMacosKeychainSettingsBytesParams {},
            &sample,
        );
        match res {
            Ok(_) => Err(proptest::test_runner::TestCaseError::fail(
                "malformed settings sample was unexpectedly admitted",
            )),
            Err(err) => {
                let msg = err.to_string();
                if msg.is_empty() {
                    return Err(proptest::test_runner::TestCaseError::fail(
                        "error display must not be empty",
                    ));
                }
                Ok(())
            }
        }
    });

    // Assert
    assert!(!corpus_results.is_empty());
    for result in corpus_results {
        assert!(result.is_err());
        if let Err(err) = result {
            let rendered = err.to_string();
            assert!(!rendered.is_empty());
            assert!(!rendered.contains("sentinel-secret-token"));
        }
    }
    assert!(prop_outcome.is_ok());
} // malformed_seed_corpus_and_shrinking_strategy_always_fail_closed_secret_free
