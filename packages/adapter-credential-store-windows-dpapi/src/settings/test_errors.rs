//! Unit tests for secret-free error formatting, persisted regression fixtures, and malformed-input `proptest` strategies in [`super`].

use std::error::Error;

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use super::{
    MAX_CALL_DEADLINE_MILLIS, MAX_DPAPI_ENTROPY_LABEL_BYTES, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS,
    MIN_DPAPI_ENTROPY_LABEL_BYTES, MIN_RETRY_ATTEMPTS, MIN_RETRY_BASE_BACKOFF_MILLIS,
    MIN_RETRY_MAX_BACKOFF_MILLIS, WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION, WindowsDpapiSettingsError,
    WindowsDpapiSettingsField, admit_windows_dpapi_settings, admit_windows_dpapi_settings_bytes,
    build_admit_windows_dpapi_settings_deps, build_admit_windows_dpapi_settings_params,
    malformed_windows_dpapi_settings_bytes_strategy,
    malformed_windows_dpapi_settings_value_strategy,
    persisted_windows_dpapi_settings_regression_fixtures,
};

/// Covers: CR-07, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display for every WindowsDpapiSettingsError variant produces a non-empty secret-free diagnostic string with zero std::error::Error source.
/// Arrange: all 23 WindowsDpapiSettingsError variants.
/// Act: format each variant via Display and inspect source().
/// Assert: every formatted message is non-empty, contains expected field names/bounds where applicable, and has source().is_none().
#[test]
fn settings_error_display_is_non_empty_and_secret_free_for_all_variants() {
    // Arrange
    let variants: [(WindowsDpapiSettingsError, &str); 23] = [
        (
            WindowsDpapiSettingsError::InputBytesExceedMaximum {
                actual_byte_length: 5_000,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            },
            "5000 exceeds maximum 4096",
        ),
        (
            WindowsDpapiSettingsError::MalformedJsonDocument,
            "not valid utf-8 json",
        ),
        (
            WindowsDpapiSettingsError::DuplicateSettingsField {
                field: WindowsDpapiSettingsField::SchemaVersion,
            },
            "schema_version",
        ),
        (
            WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            },
            "4",
        ),
        (
            WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            },
            "64",
        ),
        (
            WindowsDpapiSettingsError::NonObjectSettingsDocument,
            "json object",
        ),
        (
            WindowsDpapiSettingsError::UnknownSettingsField,
            "unrecognized field",
        ),
        (
            WindowsDpapiSettingsError::UnknownEntropyScopeName,
            "entropy_scope",
        ),
        (
            WindowsDpapiSettingsError::UnknownEntropyScopeWireCode { wire_code: 99_u8 },
            "99",
        ),
        (
            WindowsDpapiSettingsError::UnknownSettingsFieldName,
            "field spelling",
        ),
        (
            WindowsDpapiSettingsError::UnknownSettingsFieldWireCode { wire_code: 88_u8 },
            "88",
        ),
        (
            WindowsDpapiSettingsError::InvalidFieldType {
                field: WindowsDpapiSettingsField::CallDeadlineMillis,
            },
            "call_deadline_millis",
        ),
        (
            WindowsDpapiSettingsError::UnsupportedSchemaVersion {
                actual: 2,
                expected: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
            },
            "2 is unsupported; expected 1",
        ),
        (
            WindowsDpapiSettingsError::EmptyLabel {
                field: WindowsDpapiSettingsField::KeystoreNamespace,
            },
            "keystore_namespace",
        ),
        (
            WindowsDpapiSettingsError::LabelExceedsMaximum {
                field: WindowsDpapiSettingsField::EntropyLabel,
                actual_byte_length: 200,
                max_byte_length: MAX_DPAPI_ENTROPY_LABEL_BYTES,
            },
            "entropy_label",
        ),
        (
            WindowsDpapiSettingsError::InvalidLabelByte {
                field: WindowsDpapiSettingsField::KeystoreNamespace,
                byte_offset: 3,
                offending_byte: b' ',
            },
            "0x20 at offset 3",
        ),
        (
            WindowsDpapiSettingsError::PrincipalLimitOutOfBounds {
                actual: 0,
                min: MIN_HOLDER_SCOPE_PRINCIPALS,
                max: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
            "0 is outside 1..=64",
        ),
        (
            WindowsDpapiSettingsError::CallDeadlineOutOfBounds {
                actual_millis: 50,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
            "50 is outside 100..=30000",
        ),
        (
            WindowsDpapiSettingsError::RetryAttemptsOutOfBounds {
                actual: 9,
                min: MIN_RETRY_ATTEMPTS,
                max: MAX_RETRY_ATTEMPTS,
            },
            "9 is outside 0..=5",
        ),
        (
            WindowsDpapiSettingsError::RetryBaseBackoffOutOfBounds {
                actual_millis: 5,
                min_millis: MIN_RETRY_BASE_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_BASE_BACKOFF_MILLIS,
            },
            "5 is outside 10..=2000",
        ),
        (
            WindowsDpapiSettingsError::RetryMaxBackoffOutOfBounds {
                actual_millis: 20_000,
                min_millis: MIN_RETRY_MAX_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_MAX_BACKOFF_MILLIS,
            },
            "20000 is outside 50..=10000",
        ),
        (
            WindowsDpapiSettingsError::RetryBaseExceedsMaxBackoff {
                base_millis: 600,
                max_millis: 500,
            },
            "600 exceeds retry_max_backoff_millis 500",
        ),
        (
            WindowsDpapiSettingsError::RetryMaxBackoffExceedsCallDeadline {
                max_backoff_millis: 600,
                call_deadline_millis: 500,
            },
            "600 exceeds call_deadline_millis 500",
        ),
    ];

    // Act
    let messages: Vec<(String, &str, bool)> = variants
        .iter()
        .map(|(err, expected)| (err.to_string(), *expected, err.source().is_none()))
        .collect();

    // Assert
    assert_eq!(messages.len(), 23);
    for (message, expected, source_is_none) in messages {
        assert!(!message.is_empty());
        assert!(
            message.contains(expected),
            "expected Display message '{message}' to contain '{expected}'"
        );
        assert!(source_is_none);
    }
    assert_eq!(MIN_DPAPI_ENTROPY_LABEL_BYTES, 1);
    assert_eq!(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, 128);
}

/// Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD
/// Contract: persisted regression fixtures and deterministic samples from both malformed-settings proptest strategies are always rejected with non-empty secret-free errors.
/// Arrange: deterministic TestRunner, malformed bytes and value strategies, and persisted regression fixtures.
/// Act: admit every persisted fixture and 64 deterministic samples from each strategy.
/// Assert: every call returns Err with a non-empty Display string.
#[test]
fn malformed_strategies_and_regression_fixtures_are_always_refused() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let fixtures = persisted_windows_dpapi_settings_regression_fixtures();
    let mut runner = TestRunner::deterministic();
    let bytes_strategy = malformed_windows_dpapi_settings_bytes_strategy();
    let value_strategy = malformed_windows_dpapi_settings_value_strategy();

    // Act
    let mut observed_errors = Vec::new();
    for fixture in &fixtures {
        let outcome = admit_windows_dpapi_settings_bytes(&deps, params, fixture);
        observed_errors.push(outcome);
    }
    for _ in 0..64 {
        if let Ok(tree) = bytes_strategy.new_tree(&mut runner) {
            let sample = tree.current();
            observed_errors.push(admit_windows_dpapi_settings_bytes(&deps, params, &sample));
        }
        if let Ok(tree) = value_strategy.new_tree(&mut runner) {
            let sample = tree.current();
            observed_errors.push(admit_windows_dpapi_settings(&deps, params, sample));
        }
    }

    // Assert
    assert!(!observed_errors.is_empty());
    for outcome in observed_errors {
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert!(!err.to_string().is_empty());
        }
    }
}
