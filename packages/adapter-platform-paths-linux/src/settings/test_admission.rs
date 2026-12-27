//! Unit tests for JSON value and raw-byte pre-fold settings admission, shrinking malformed-settings properties, and persisted fuzz regression fixtures in [`super`].

#![allow(clippy::expect_used)]

use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PlatformPathsDeclarationError, PlatformPathsTransientFailureClass,
    ST02_STORE_ROOT_COUNT, StoreRootKind,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::{
    AdmitLinuxPlatformPathsSettingsBytesDepsOverrides, AdmitLinuxPlatformPathsSettingsBytesFn,
    AdmitLinuxPlatformPathsSettingsBytesParamsOverrides,
    AdmitLinuxPlatformPathsSettingsDepsOverrides, AdmitLinuxPlatformPathsSettingsFn,
    AdmitLinuxPlatformPathsSettingsParamsOverrides, DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
    DEFAULT_LINUX_MAX_PATH_BYTES, DEFAULT_LINUX_MAX_RETRY_ATTEMPTS,
    DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS, FUZZ_REGRESSION_FIXTURES,
    LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, LinuxCallBoundsKey,
    LinuxOverridePathRejectionReason, LinuxPlatformPathsSettingsError, LinuxSettingsTopLevelKey,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    admit_linux_platform_paths_settings, admit_linux_platform_paths_settings_bytes,
    arb_malformed_linux_settings_json_bytes, build_admit_linux_platform_paths_settings_bytes_deps,
    build_admit_linux_platform_paths_settings_bytes_params,
    build_admit_linux_platform_paths_settings_deps,
    build_admit_linux_platform_paths_settings_params,
    build_valid_linux_platform_paths_settings_json,
};

fn admit_doc(document: Value) -> super::LinuxPlatformPathsSettingsReturn {
    let admit_fn: AdmitLinuxPlatformPathsSettingsFn = admit_linux_platform_paths_settings;
    let deps = build_admit_linux_platform_paths_settings_deps(
        AdmitLinuxPlatformPathsSettingsDepsOverrides::default(),
    );
    let params = build_admit_linux_platform_paths_settings_params(
        AdmitLinuxPlatformPathsSettingsParamsOverrides::default(),
    );
    admit_fn(&deps, params, document)
}

fn admit_bytes(raw_json_bytes: &[u8]) -> super::LinuxPlatformPathsSettingsReturn {
    let admit_fn: AdmitLinuxPlatformPathsSettingsBytesFn =
        admit_linux_platform_paths_settings_bytes;
    let deps = build_admit_linux_platform_paths_settings_bytes_deps(
        AdmitLinuxPlatformPathsSettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_linux_platform_paths_settings_bytes_params(
        AdmitLinuxPlatformPathsSettingsBytesParamsOverrides::default(),
    );
    admit_fn(&deps, params, raw_json_bytes)
}

/// Covers: XA-01, BRANCH-ADMIT-JSON-DEPTH-EXCEEDED, BRANCH-ADMIT-JSON-NODES-EXCEEDED, BRANCH-ADMIT-JSON-OBJECT-KEYS-EXCEEDED, BRANCH-ADMIT-JSON-STRING-BYTES-EXCEEDED, BRANCH-ADMIT-JSON-ARRAY-LEN-EXCEEDED
/// Contract: admit_linux_platform_paths_settings enforces all five pre-decode JSON structural ceilings before field decoding.
/// Arrange: five JSON documents individually violating depth, node count, object keys, string bytes, and array length ceilings.
/// Act: pass each document to admit_linux_platform_paths_settings.
/// Assert: each document returns the exact matching structural ceiling refusal.
#[test]
fn admit_json_enforces_all_structural_ceilings() {
    // Arrange
    let deep = json!({"schema_version": 1, "a": {"b": {"c": {"d": 1}}}});

    let mut many_nodes_map = Map::new();
    for idx in 0..9_usize {
        let arr: Vec<Value> = (0..MAX_SETTINGS_JSON_ARRAY_LEN).map(|n| json!(n)).collect();
        let _ = many_nodes_map.insert(format!("k{idx}"), Value::Array(arr));
    }
    let many_nodes = Value::Object(many_nodes_map);

    let mut many_keys_map = Map::new();
    let over_keys = MAX_SETTINGS_JSON_KEYS_PER_OBJECT.saturating_add(1);
    for idx in 0..over_keys {
        let _ = many_keys_map.insert(format!("k{idx}"), json!(idx));
    }
    let many_keys = Value::Object(many_keys_map);

    let over_str_len = MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1);
    let long_string = json!({"schema_version": 1, "s": "x".repeat(over_str_len)});

    let over_arr_len = MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1);
    let long_array = json!({
        "schema_version": 1,
        "call_bounds": {
            "retryable_transient_failures": vec!["os_environment_lookup_busy"; over_arr_len]
        }
    });

    // Act
    let deep_res = admit_doc(deep);
    let many_nodes_res = admit_doc(many_nodes);
    let many_keys_res = admit_doc(many_keys);
    let long_string_res = admit_doc(long_string);
    let long_array_res = admit_doc(long_array);

    // Assert
    assert_eq!(
        deep_res,
        Err(
            LinuxPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                max_allowed: MAX_SETTINGS_JSON_DEPTH,
            }
        )
    );
    assert_eq!(
        many_nodes_res,
        Err(
            LinuxPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            }
        )
    );
    assert_eq!(
        many_keys_res,
        Err(LinuxPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
            actual_keys: over_keys,
            max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
        })
    );
    assert_eq!(
        long_string_res,
        Err(
            LinuxPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                actual_bytes: over_str_len,
                max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
            }
        )
    );
    assert_eq!(
        long_array_res,
        Err(
            LinuxPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                actual_len: over_arr_len,
                max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
            }
        )
    );
} // admit_json_enforces_all_structural_ceilings

/// Covers: XA-01, BRANCH-ADMIT-JSON-ROOT-NOT-OBJECT, BRANCH-ADMIT-JSON-UNKNOWN-TOP-LEVEL-KEY, BRANCH-ADMIT-JSON-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-JSON-INVALID-TOP-LEVEL-FIELD-TYPE, BRANCH-ADMIT-JSON-UNSUPPORTED-SCHEMA-VERSION
/// Contract: admit_linux_platform_paths_settings refuses non-object roots, unknown top-level keys, missing schema_version, invalid top-level field types, and unsupported schema versions.
/// Arrange: JSON documents covering each root-level schema and type failure.
/// Act: invoke admit_linux_platform_paths_settings on each document.
/// Assert: each returns the exact expected top-level refusal variant.
#[test]
fn admit_json_refuses_root_and_top_level_schema_errors() {
    // Arrange
    let cases = [
        (
            json!([]),
            LinuxPlatformPathsSettingsError::RootDocumentMustBeObject,
        ),
        (
            json!({"schema_version": 1, "unexpected": true}),
            LinuxPlatformPathsSettingsError::UnknownTopLevelKey,
        ),
        (
            json!({}),
            LinuxPlatformPathsSettingsError::MissingSchemaVersion,
        ),
        (
            json!({"schema_version": "1"}),
            LinuxPlatformPathsSettingsError::InvalidFieldType {
                key: LinuxSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({"schema_version": 70_000}),
            LinuxPlatformPathsSettingsError::InvalidFieldType {
                key: LinuxSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({"schema_version": 2}),
            LinuxPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: 2,
                supported_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            },
        ),
        (
            json!({"schema_version": 1, "max_path_bytes": "4096"}),
            LinuxPlatformPathsSettingsError::InvalidFieldType {
                key: LinuxSettingsTopLevelKey::MaxPathBytes,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": []}),
            LinuxPlatformPathsSettingsError::InvalidFieldType {
                key: LinuxSettingsTopLevelKey::CallBounds,
            },
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": "bad"}),
            LinuxPlatformPathsSettingsError::InvalidFieldType {
                key: LinuxSettingsTopLevelKey::StoreRootOverrides,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| (admit_doc(doc), expected))
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // admit_json_refuses_root_and_top_level_schema_errors

/// Covers: XA-01, SI-03, BRANCH-ADMIT-JSON-INVALID-PATH-BYTE-LIMIT, BRANCH-ADMIT-JSON-UNKNOWN-CALL-BOUNDS-KEY, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS-FIELD-TYPE, BRANCH-ADMIT-JSON-UNKNOWN-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-DUPLICATE-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS
/// Contract: admit_linux_platform_paths_settings refuses out-of-range max_path_bytes, unknown or mistyped call_bounds fields, unknown or duplicate transient failure classes, and invalid call bounds.
/// Arrange: JSON documents for each call_bounds and path_byte_limit refusal branch.
/// Act: invoke admit_linux_platform_paths_settings on each document.
/// Assert: each returns the exact expected refusal variant.
#[test]
fn admit_json_refuses_call_bounds_and_path_limit_errors() {
    // Arrange
    let low_path = MIN_STORE_ROOT_PATH_BYTES.saturating_sub(1);
    let low_deadline = MIN_DISCOVERY_DEADLINE_MILLIS.saturating_sub(1);
    let cases = [
        (
            json!({"schema_version": 1, "max_path_bytes": low_path}),
            LinuxPlatformPathsSettingsError::InvalidPathByteLimit(
                PlatformPathsDeclarationError::PathBytesOutOfBounds {
                    max_path_bytes: low_path,
                    min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                    max_allowed: MAX_STORE_ROOT_PATH_BYTES,
                },
            ),
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"extra": 1}}),
            LinuxPlatformPathsSettingsError::UnknownCallBoundsKey,
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"deadline_millis": "fast"}}),
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::DeadlineMillis,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 300}}),
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::MaxRetryAttempts,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retry_base_backoff_millis": -5}}),
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::RetryBaseBackoffMillis,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": "not_array"}}),
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::RetryableTransientFailures,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": [42]}}),
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::RetryableTransientFailures,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": ["unknown_failure"]}}),
            LinuxPlatformPathsSettingsError::UnknownTransientFailureClassName,
        ),
        (
            json!({
                "schema_version": 1,
                "call_bounds": {
                    "retryable_transient_failures": [
                        "os_environment_lookup_busy",
                        "os_environment_lookup_busy"
                    ]
                }
            }),
            LinuxPlatformPathsSettingsError::DuplicateTransientFailureClass {
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"deadline_millis": low_deadline}}),
            LinuxPlatformPathsSettingsError::InvalidCallBounds(
                PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                    deadline_millis: low_deadline,
                    min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                    max_allowed: MAX_DISCOVERY_DEADLINE_MILLIS,
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| (admit_doc(doc), expected))
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // admit_json_refuses_call_bounds_and_path_limit_errors

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-UNKNOWN-STORE-ROOT-KEY, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-VALUE-TYPE, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-PATH, BRANCH-ADMIT-JSON-COINCIDING-OVERRIDES, BRANCH-ADMIT-JSON-OVERLAPPING-OVERRIDES
/// Contract: admit_linux_platform_paths_settings refuses unknown store-root keys, non-string override values, invalid override paths, coinciding overrides, and overlapping overrides.
/// Arrange: JSON documents for each store_root_overrides refusal branch.
/// Act: invoke admit_linux_platform_paths_settings on each document.
/// Assert: each returns the exact expected store-root override refusal variant.
#[test]
fn admit_json_refuses_store_root_override_errors() {
    // Arrange
    let cases = [
        (
            json!({"schema_version": 1, "store_root_overrides": {"not_a_root": "/var/lib/ct"}}),
            LinuxPlatformPathsSettingsError::UnknownStoreRootKey,
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": {"config": 123}}),
            LinuxPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
                store_root: StoreRootKind::Config,
            },
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": {"config": "/var/lib/../etc"}}),
            LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::Config,
                reason: LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "config": "/var/lib/ct/same",
                    "temporary": "/var/lib/ct/same"
                }
            }),
            LinuxPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::Temporary,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "config": "/var/lib/ct",
                    "temporary": "/var/lib/ct/tmp"
                }
            }),
            LinuxPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::Config,
                descendant_root: StoreRootKind::Temporary,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| (admit_doc(doc), expected))
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // admit_json_refuses_store_root_override_errors

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-VALID-DEFAULTS, BRANCH-ADMIT-JSON-VALID-EXPLICIT-OVERRIDES
/// Contract: admit_linux_platform_paths_settings applies declared Linux defaults (including zero-retry omitted defaults) and admits explicit overrides across all six ST-02 store roots.
/// Arrange: minimal defaults document, zero-retry omitted-backoff document, and full explicit overrides document from builder.
/// Act: call admit_linux_platform_paths_settings on all three documents.
/// Assert: minimal document carries all Linux defaults; zero-retry document carries 0 backoff and empty retryable set; full document carries all 6 distinct overrides.
#[test]
fn admit_json_admits_defaults_zero_retry_and_explicit_overrides() {
    // Arrange
    let minimal = json!({"schema_version": 1});
    let zero_retry = json!({
        "schema_version": 1,
        "call_bounds": {"max_retry_attempts": 0}
    });
    let explicit_doc = build_valid_linux_platform_paths_settings_json();

    // Act
    let defaults_admitted = admit_doc(minimal).expect("minimal schema_version: 1 document admits");
    let zero_retry_admitted =
        admit_doc(zero_retry).expect("zero-retry omitted-backoff document admits");
    let explicit_admitted = admit_doc(explicit_doc).expect("full valid document admits");

    // Assert
    assert_eq!(
        defaults_admitted.max_path_bytes(),
        DEFAULT_LINUX_MAX_PATH_BYTES
    );
    assert_eq!(
        defaults_admitted.call_bounds().deadline_millis(),
        DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults_admitted.call_bounds().max_retry_attempts(),
        DEFAULT_LINUX_MAX_RETRY_ATTEMPTS
    );
    assert_eq!(
        defaults_admitted.call_bounds().retry_base_backoff_millis(),
        DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults_admitted
            .call_bounds()
            .retryable_transient_failures()
            .len(),
        PlatformPathsTransientFailureClass::ALL.len()
    );
    assert!(defaults_admitted.store_root_overrides().is_empty());

    assert_eq!(zero_retry_admitted.call_bounds().max_retry_attempts(), 0);
    assert_eq!(
        zero_retry_admitted
            .call_bounds()
            .retry_base_backoff_millis(),
        0
    );
    assert!(
        zero_retry_admitted
            .call_bounds()
            .retryable_transient_failures()
            .is_empty()
    );

    assert_eq!(
        explicit_admitted.store_root_overrides().len(),
        ST02_STORE_ROOT_COUNT
    );
} // admit_json_admits_defaults_zero_retry_and_explicit_overrides

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: admit_linux_platform_paths_settings_bytes refuses payloads exceeding MAX_SETTINGS_JSON_BYTES before parsing, refuses invalid UTF-8/JSON syntax, and delegates valid JSON to admit_linux_platform_paths_settings.
/// Arrange: an oversized byte slice (MAX_SETTINGS_JSON_BYTES + 1), malformed JSON bytes, invalid UTF-8 bytes, and valid JSON bytes.
/// Act: call admit_linux_platform_paths_settings_bytes on each input.
/// Assert: oversized returns JsonDocumentBytesExceedLimit, malformed/invalid UTF-8 return InvalidJsonSyntax, and valid bytes return Ok matching admit_linux_platform_paths_settings.
#[test]
fn admit_bytes_enforces_size_limit_syntax_and_delegates() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];
    let bad_json = b"{\"schema_version\":";
    let bad_utf8: &[u8] = &[0xFF, 0xFE, 0xFD];
    let valid_bytes = br#"{"schema_version":1}"#;

    // Act
    let over_res = admit_bytes(&oversized);
    let bad_json_res = admit_bytes(bad_json);
    let bad_utf8_res = admit_bytes(bad_utf8);
    let valid_res = admit_bytes(valid_bytes);

    // Assert
    assert_eq!(
        over_res,
        Err(
            LinuxPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        bad_json_res,
        Err(LinuxPlatformPathsSettingsError::InvalidJsonSyntax)
    );
    assert_eq!(
        bad_utf8_res,
        Err(LinuxPlatformPathsSettingsError::InvalidJsonSyntax)
    );
    assert_eq!(valid_res, admit_doc(json!({"schema_version": 1})));
} // admit_bytes_enforces_size_limit_syntax_and_delegates

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: every persisted fuzz regression fixture and every sample from arb_malformed_linux_settings_json_bytes is refused fail-closed without panic.
/// Arrange: FUZZ_REGRESSION_FIXTURES and bounded proptest cases from arb_malformed_linux_settings_json_bytes.
/// Act: run admit_linux_platform_paths_settings_bytes over every regression fixture and generated malformed byte slice.
/// Assert: every call returns Err(err) with non-empty Display output.
#[test]
fn fuzz_regression_fixtures_and_malformed_generator_fail_closed() {
    // Arrange
    let fixtures = FUZZ_REGRESSION_FIXTURES;
    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 64,
        ..proptest::test_runner::Config::default()
    });
    let strategy = arb_malformed_linux_settings_json_bytes();

    // Act
    let fixture_results: Vec<_> = fixtures
        .iter()
        .map(|fixture| admit_bytes(fixture))
        .collect();
    let prop_res = runner.run(&strategy, |bytes| {
        let res = admit_bytes(&bytes);
        prop_assert!(res.is_err());
        if let Err(err) = res {
            prop_assert!(!err.to_string().is_empty());
        }
        Ok(())
    });

    // Assert
    for res in fixture_results {
        let Err(err) = res else {
            assert!(res.is_err(), "regression fixture must fail closed");
            continue;
        };
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(prop_res, Ok(()));
} // fuzz_regression_fixtures_and_malformed_generator_fail_closed
