//! Unit and property tests for [`super::admit_linux_secret_service_settings_bytes`] and [`super::admit_linux_secret_service_settings`].

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MIN_HOLDER_SCOPE_PRINCIPALS, WrappingKeyWidthClass,
};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Map, Value, json};

use super::{
    AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettingsConstructorParamsOverrides,
    LinuxSecretServiceSettingsError, LinuxSecretServiceSettingsField, MAX_MAX_RETRY_ATTEMPTS,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES,
    MIN_MAX_RETRY_ATTEMPTS, admit_linux_secret_service_settings,
    admit_linux_secret_service_settings_bytes, build_linux_secret_service_settings,
    malformed_settings_bytes_strategy, malformed_settings_value_strategy,
    valid_settings_json_strategy,
};

/// Covers: XA-01, BRANCH-BYTES-EXCEEDS-MAX-JSON-BYTES
/// Contract: admit_linux_secret_service_settings_bytes refuses slices longer than MAX_SETTINGS_JSON_BYTES before parsing.
/// Arrange: a raw byte slice of length MAX_SETTINGS_JSON_BYTES + 1.
/// Act: call admit_linux_secret_service_settings_bytes.
/// Assert: returns Err(JsonByteLengthExceedsMaximum) with exact actual and max lengths.
#[test]
fn admit_bytes_rejects_oversized_payload_before_parsing() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let oversized_len = MAX_SETTINGS_JSON_BYTES.saturating_add(1);
    let payload = vec![b' '; oversized_len];

    // Act
    let result = admit_linux_secret_service_settings_bytes(&deps, params, &payload);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
                actual_byte_length: oversized_len,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
} // admit_bytes_rejects_oversized_payload_before_parsing

/// Covers: XA-01, CR-07, BRANCH-BYTES-INVALID-JSON-SYNTAX
/// Contract: admit_linux_secret_service_settings_bytes maps malformed UTF-8 or JSON syntax to secret-free InvalidJsonSyntax with line and column.
/// Arrange: malformed JSON bytes containing a secret sentinel token.
/// Act: call admit_linux_secret_service_settings_bytes.
/// Assert: returns Err(InvalidJsonSyntax { line: 1, column: 2 }) and Display omits the raw secret token.
#[test]
fn admit_bytes_rejects_invalid_json_syntax_without_leaking_input() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let raw = b"{SUPER_SECRET_SENTINEL";

    // Act
    let result = admit_linux_secret_service_settings_bytes(&deps, params, raw);

    // Assert
    assert_eq!(
        result,
        Err(LinuxSecretServiceSettingsError::InvalidJsonSyntax { line: 1, column: 2 })
    );
    if let Err(err) = result {
        assert!(!err.to_string().contains("SUPER_SECRET_SENTINEL"));
    }
} // admit_bytes_rejects_invalid_json_syntax_without_leaking_input

/// Covers: XA-01, IW-04, BRANCH-BYTES-DELEGATE-ADMISSION, BRANCH-ADMIT-DELEGATE-CONSTRUCTOR
/// Contract: admit_linux_secret_service_settings_bytes delegates parsed JSON to admit_linux_secret_service_settings and returns the admitted settings.
/// Arrange: valid JSON bytes specifying schema_version "v1", kernel_keyring_fallback mode, and Bits512 width.
/// Act: call admit_linux_secret_service_settings_bytes.
/// Assert: returns Ok matching build_linux_secret_service_settings with the same overrides.
#[test]
fn admit_bytes_delegates_valid_json_with_defaults_and_overrides() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let raw = br#"{
        "schema_version": "v1",
        "backend_mode": "kernel_keyring_fallback",
        "max_authorized_principals": 4,
        "accepted_wrapping_key_widths": ["wrapping_key_512_bit"]
    }"#;
    let expected =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            backend_mode: Some(LinuxSecretServiceBackendMode::KernelKeyringFallback),
            max_authorized_principals: Some(4),
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits512])),
            ..Default::default()
        });

    // Act
    let result = admit_linux_secret_service_settings_bytes(&deps, params, raw);

    // Assert
    assert_eq!(result, Ok(expected));
} // admit_bytes_delegates_valid_json_with_defaults_and_overrides

/// Covers: XA-01, BRANCH-ADMIT-JSON-DEPTH-EXCEEDED, BRANCH-ADMIT-JSON-NODES-EXCEEDED, BRANCH-ADMIT-JSON-CONTENT-BYTES-EXCEEDED, BRANCH-ADMIT-ROOT-NOT-OBJECT
/// Contract: admit_linux_secret_service_settings enforces iterative depth, node-count, cumulative string/key byte ceilings, and object-root requirement.
/// Arrange: four serde_json::Value inputs violating depth (> 8), node count (> 128), cumulative string bytes (> 8192), and non-object root.
/// Act: call admit_linux_secret_service_settings on each document.
/// Assert: each document returns its exact structural refusal variant.
#[test]
fn admit_value_enforces_structural_ceilings_and_object_root() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};

    let mut deep = json!(1);
    for _ in 0..MAX_SETTINGS_JSON_DEPTH {
        let mut map = Map::new();
        map.insert("n".to_owned(), deep);
        deep = Value::Object(map);
    }

    let mut wide_map = Map::new();
    for idx in 0..MAX_SETTINGS_JSON_NODES {
        wide_map.insert(format!("k{idx}"), json!(idx));
    }
    let wide = Value::Object(wide_map);

    let big_value = "x".repeat(MAX_SETTINGS_JSON_BYTES);
    let big_doc = json!({
        "schema_version": 1,
        "keystore_namespace": big_value,
    });
    let expected_big_bytes = "schema_version"
        .len()
        .saturating_add("keystore_namespace".len())
        .saturating_add(MAX_SETTINGS_JSON_BYTES);

    // Act
    let deep_result = admit_linux_secret_service_settings(&deps, params, deep);
    let wide_result = admit_linux_secret_service_settings(&deps, params, wide);
    let big_result = admit_linux_secret_service_settings(&deps, params, big_doc);
    let non_object_result = admit_linux_secret_service_settings(&deps, params, json!([1, 2]));

    // Assert
    assert_eq!(
        deep_result,
        Err(LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        wide_result,
        Err(
            LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            }
        )
    );
    assert_eq!(
        big_result,
        Err(
            LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
                actual_byte_length: expected_big_bytes,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        non_object_result,
        Err(LinuxSecretServiceSettingsError::RootMustBeJsonObject)
    );
} // admit_value_enforces_structural_ceilings_and_object_root

/// Covers: XA-01, CR-07, BRANCH-ADMIT-UNKNOWN-FIELD, BRANCH-ADMIT-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-INVALID-FIELD-TYPE
/// Contract: admit_linux_secret_service_settings rejects unknown keys without echoing raw text, missing schema_version, and mistyped field values.
/// Arrange: JSON objects with an unknown secret key, an empty object missing schema_version, and mistyped fields across scalar and array slots.
/// Act: call admit_linux_secret_service_settings on each case.
/// Assert: each case returns its exact expected error variant and UnknownSettingField Display omits raw key text.
#[test]
fn admit_value_rejects_unknown_missing_and_mistyped_fields() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let unknown_key = "secret_unknown_field";
    let cases = [
        (
            json!({ "schema_version": 1, "secret_unknown_field": true }),
            LinuxSecretServiceSettingsError::UnknownSettingField {
                field_name_byte_length: unknown_key.len(),
            },
        ),
        (
            json!({}),
            LinuxSecretServiceSettingsError::MissingRequiredField {
                field: LinuxSecretServiceSettingsField::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": null }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": -1 }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": 1, "keystore_namespace": 42 }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::KeystoreNamespace,
            },
        ),
        (
            json!({ "schema_version": 1, "collection_label": false }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::CollectionLabel,
            },
        ),
        (
            json!({ "schema_version": 1, "backend_mode": true }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::BackendMode,
            },
        ),
        (
            json!({ "schema_version": 1, "max_authorized_principals": 1.5 }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::MaxAuthorizedPrincipals,
            },
        ),
        (
            json!({ "schema_version": 1, "call_deadline_millis": "5000" }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::CallDeadlineMillis,
            },
        ),
        (
            json!({ "schema_version": 1, "max_retry_attempts": -2 }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::MaxRetryAttempts,
            },
        ),
        (
            json!({ "schema_version": 1, "retry_backoff_millis": null }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::RetryBackoffMillis,
            },
        ),
        (
            json!({ "schema_version": 1, "accepted_wrapping_key_widths": "wrapping_key_256_bit" }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::AcceptedWrappingKeyWidths,
            },
        ),
        (
            json!({ "schema_version": 1, "accepted_wrapping_key_widths": [256] }),
            LinuxSecretServiceSettingsError::InvalidFieldType {
                field: LinuxSecretServiceSettingsField::AcceptedWrappingKeyWidths,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_linux_secret_service_settings(&deps, params, doc),
                expected,
            )
        })
        .collect();

    // Assert
    for (result, expected) in results {
        assert_eq!(result, Err(expected));
        if let Err(err) = result {
            assert!(!err.to_string().contains(unknown_key));
        }
    }
} // admit_value_rejects_unknown_missing_and_mistyped_fields

/// Covers: XA-01, IW-04, BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-UNSUPPORTED-BACKEND-MODE, BRANCH-ADMIT-ACCEPTED-WIDTHS-EMPTY, BRANCH-ADMIT-ACCEPTED-WIDTHS-UNKNOWN, BRANCH-ADMIT-ACCEPTED-WIDTHS-DUPLICATE, BRANCH-ADMIT-UNSIGNED-CONVERSION-OUT-OF-RANGE
/// Contract: admit_linux_secret_service_settings refuses unsupported schema versions, unsupported backend modes, empty/unknown/duplicate wrapping-key widths, and u64-to-u8/usize narrowing overflow.
/// Arrange: JSON objects exercising each enum-decoding refusal, width-array refusal, and u8 overflow on max_retry_attempts plus u64::MAX on max_authorized_principals.
/// Act: call admit_linux_secret_service_settings on each case.
/// Assert: each case returns its exact expected LinuxSecretServiceSettingsError variant.
#[test]
fn admit_value_rejects_unsupported_enums_widths_and_unsigned_overflow() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let cases = [
        (
            json!({ "schema_version": "v2" }),
            LinuxSecretServiceSettingsError::UnsupportedSchemaVersion,
        ),
        (
            json!({ "schema_version": 99_999 }),
            LinuxSecretServiceSettingsError::UnsupportedSchemaVersion,
        ),
        (
            json!({ "schema_version": 1, "backend_mode": "macos_keychain" }),
            LinuxSecretServiceSettingsError::UnsupportedBackendMode,
        ),
        (
            json!({ "schema_version": 1, "backend_mode": 300 }),
            LinuxSecretServiceSettingsError::UnsupportedBackendMode,
        ),
        (
            json!({ "schema_version": 1, "accepted_wrapping_key_widths": [] }),
            LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths,
        ),
        (
            json!({
                "schema_version": 1,
                "accepted_wrapping_key_widths": [
                    WrappingKeyWidthClass::Bits256.name(),
                    "wrapping_key_128_bit"
                ]
            }),
            LinuxSecretServiceSettingsError::UnsupportedWrappingKeyWidth { element_index: 1 },
        ),
        (
            json!({
                "schema_version": 1,
                "accepted_wrapping_key_widths": [
                    WrappingKeyWidthClass::Bits256.name(),
                    WrappingKeyWidthClass::Bits256.name()
                ]
            }),
            LinuxSecretServiceSettingsError::DuplicateWrappingKeyWidth {
                width: WrappingKeyWidthClass::Bits256,
            },
        ),
        (
            json!({ "schema_version": 1, "max_retry_attempts": 1_000 }),
            LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange {
                actual: 1_000,
                min: MIN_MAX_RETRY_ATTEMPTS,
                max: MAX_MAX_RETRY_ATTEMPTS,
            },
        ),
        (
            json!({ "schema_version": 1, "max_authorized_principals": u64::MAX }),
            LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
                actual: u64::MAX,
                min: MIN_HOLDER_SCOPE_PRINCIPALS,
                max: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_linux_secret_service_settings(&deps, params, doc),
                expected,
            )
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // admit_value_rejects_unsupported_enums_widths_and_unsigned_overflow

/// Covers: XA-01, IW-04, CR-07, BRANCH-BYTES-DELEGATE-ADMISSION, BRANCH-ADMIT-DELEGATE-CONSTRUCTOR, BRANCH-SETTINGS-VALID
/// Contract: every sample from valid_settings_json_strategy is admitted deterministically, and every sample from malformed_settings_value_strategy and malformed_settings_bytes_strategy is refused with secret-free Display.
/// Arrange: deterministic proptest TestRunner with fixed case count (32) over valid, malformed value, and malformed bytes strategies.
/// Act: run admission on each generated sample through admit_linux_secret_service_settings and admit_linux_secret_service_settings_bytes.
/// Assert: all valid samples return Ok and idempotent bytes/value admission; all malformed samples return Err with non-empty Display.
#[test]
fn proptest_valid_and_malformed_settings_strategies_match_admission_contract() {
    // Arrange
    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};
    let mut runner = TestRunner::new(Config::with_cases(32));

    // Act
    let valid_run = runner.run(&valid_settings_json_strategy(), |doc| {
        let from_value = admit_linux_secret_service_settings(&deps, params, doc.clone());
        let encoded = serde_json::to_vec(&doc).unwrap_or_default();
        let from_bytes = admit_linux_secret_service_settings_bytes(&deps, params, &encoded);
        proptest::prop_assert!(from_value.is_ok());
        proptest::prop_assert_eq!(from_value, from_bytes);
        Ok(())
    });

    let malformed_value_run = runner.run(&malformed_settings_value_strategy(), |doc| {
        let result = admit_linux_secret_service_settings(&deps, params, doc);
        proptest::prop_assert!(result.is_err());
        if let Err(err) = result {
            proptest::prop_assert!(!err.to_string().is_empty());
        }
        Ok(())
    });

    let malformed_bytes_run = runner.run(&malformed_settings_bytes_strategy(), |raw| {
        let result = admit_linux_secret_service_settings_bytes(&deps, params, &raw);
        proptest::prop_assert!(result.is_err());
        if let Err(err) = result {
            proptest::prop_assert!(!err.to_string().is_empty());
        }
        Ok(())
    });

    // Assert
    assert!(valid_run.is_ok());
    assert!(malformed_value_run.is_ok());
    assert!(malformed_bytes_run.is_ok());
} // proptest_valid_and_malformed_settings_strategies_match_admission_contract
