//! Unit tests covering JSON-value and raw-byte macOS settings admission (`admit_macos_platform_paths_settings`, `admit_macos_platform_paths_settings_bytes`), regression fixtures, and `proptest` malformed-input shrinking for [`super`].

use std::collections::BTreeSet;

use platform_paths_port::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsDeclarationError,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use proptest::prelude::proptest;
use serde_json::{Map, Value, json};

use super::{
    AdmitMacosPlatformPathsSettingsBytesFn, AdmitMacosPlatformPathsSettingsFn,
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    DEFAULT_MACOS_MAX_RETRY_ATTEMPTS, DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
    MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MACOS_SETTINGS_REGRESSION_FIXTURES,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    MacosCallBoundsKey, MacosOverridePathRejectionReason, MacosPlatformPathsSettingsError,
    MacosSettingsTopLevelKey, MacosStoreRootOverridePath, admit_macos_platform_paths_settings,
    admit_macos_platform_paths_settings_bytes, arb_malformed_macos_settings_json_bytes,
    build_admit_macos_platform_paths_settings_bytes_deps,
    build_admit_macos_platform_paths_settings_bytes_params,
    build_admit_macos_platform_paths_settings_deps,
    build_admit_macos_platform_paths_settings_params,
};

// Covers: XA-01, BRANCH-ADMIT-JSON-DEPTH-EXCEEDED, BRANCH-ADMIT-JSON-NODES-EXCEEDED, BRANCH-ADMIT-JSON-OBJECT-KEYS-EXCEEDED, BRANCH-ADMIT-JSON-STRING-BYTES-EXCEEDED, BRANCH-ADMIT-JSON-ARRAY-LEN-EXCEEDED
// Contract: Pre-admission structural walk enforces depth, total node count, per-object key count, string UTF-8 byte length, and array length ceilings fail-closed prior to field decoding.
// Arrange: Five JSON documents each violating one structural ceiling.
// Act: Invoke admit_macos_platform_paths_settings on each document.
// Assert: Each document is refused with the exact corresponding structural-ceiling MacosPlatformPathsSettingsError.
#[test]
fn admit_json_enforces_all_pre_decode_structural_ceilings() {
    // Arrange
    let admit_fn: AdmitMacosPlatformPathsSettingsFn = admit_macos_platform_paths_settings;
    let deps = build_admit_macos_platform_paths_settings_deps();
    let too_deep = json!({ "a": { "b": { "c": { "d": 1 } } } });
    let mut many_nodes = Map::new();
    for index in 0..8_usize {
        many_nodes.insert(
            format!("k{index}"),
            Value::Array(vec![Value::from(1_u64); MAX_SETTINGS_JSON_ARRAY_LEN]),
        );
    }
    let mut too_many_keys = Map::new();
    for index in 0..=MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
        too_many_keys.insert(format!("k{index}"), Value::from(1_u64));
    }
    let oversized_string = format!("/{}", "x".repeat(MAX_SETTINGS_JSON_STRING_BYTES));
    let expected_bytes = oversized_string.len();
    let long_array =
        vec!["os_environment_lookup_busy"; MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1)];
    let cases = [
        (
            too_deep,
            MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                max_allowed: MAX_SETTINGS_JSON_DEPTH,
            },
        ),
        (
            Value::Object(many_nodes),
            MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            },
        ),
        (
            Value::Object(too_many_keys),
            MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
                actual_keys: MAX_SETTINGS_JSON_KEYS_PER_OBJECT.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": { "config": oversized_string }
            }),
            MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                actual_bytes: expected_bytes,
                max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "call_bounds": { "retryable_transient_failures": long_array }
            }),
            MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                actual_len: MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_fn(
                    &deps,
                    build_admit_macos_platform_paths_settings_params(),
                    doc,
                ),
                expected,
            )
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_json_enforces_all_pre_decode_structural_ceilings

// Covers: XA-01, SI-03, BRANCH-ADMIT-JSON-ROOT-NOT-OBJECT, BRANCH-ADMIT-JSON-UNKNOWN-TOP-LEVEL-KEY, BRANCH-ADMIT-JSON-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-JSON-INVALID-TOP-LEVEL-FIELD-TYPE, BRANCH-ADMIT-JSON-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-JSON-INVALID-PATH-BYTE-LIMIT
// Contract: Top-level JSON admission refuses non-object roots, unknown keys, missing/wrong-type/unsupported schema_version, wrong-type optional top-level fields, and out-of-range max_path_bytes fail-closed.
// Arrange: Table of malformed top-level JSON documents with exact expected MacosPlatformPathsSettingsError values.
// Act: Call admit_macos_platform_paths_settings for each document.
// Assert: Every case produces the exact expected refusal.
#[test]
fn admit_json_refuses_top_level_schema_and_type_defects() {
    // Arrange
    let cases = [
        (
            json!(null),
            MacosPlatformPathsSettingsError::RootDocumentMustBeObject,
        ),
        (
            json!([]),
            MacosPlatformPathsSettingsError::RootDocumentMustBeObject,
        ),
        (
            json!({ "schema_version": 1, "extra": 1 }),
            MacosPlatformPathsSettingsError::UnknownTopLevelKey,
        ),
        (
            json!({}),
            MacosPlatformPathsSettingsError::MissingSchemaVersion,
        ),
        (
            json!({ "schema_version": "1" }),
            MacosPlatformPathsSettingsError::InvalidFieldType {
                key: MacosSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": 70_000 }),
            MacosPlatformPathsSettingsError::InvalidFieldType {
                key: MacosSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({ "schema_version": 2 }),
            MacosPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: 2,
                supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            },
        ),
        (
            json!({ "schema_version": 1, "max_path_bytes": "1024" }),
            MacosPlatformPathsSettingsError::InvalidFieldType {
                key: MacosSettingsTopLevelKey::MaxPathBytes,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": "fast" }),
            MacosPlatformPathsSettingsError::InvalidFieldType {
                key: MacosSettingsTopLevelKey::CallBounds,
            },
        ),
        (
            json!({ "schema_version": 1, "store_root_overrides": [] }),
            MacosPlatformPathsSettingsError::InvalidFieldType {
                key: MacosSettingsTopLevelKey::StoreRootOverrides,
            },
        ),
        (
            json!({ "schema_version": 1, "max_path_bytes": 15 }),
            MacosPlatformPathsSettingsError::InvalidPathByteLimit(
                PlatformPathsDeclarationError::PathBytesOutOfBounds {
                    max_path_bytes: 15,
                    min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                    max_allowed: MAX_STORE_ROOT_PATH_BYTES,
                },
            ),
        ),
    ];

    // Act
    let deps = build_admit_macos_platform_paths_settings_deps();
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_macos_platform_paths_settings(
                    &deps,
                    build_admit_macos_platform_paths_settings_params(),
                    doc,
                ),
                expected,
            )
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_json_refuses_top_level_schema_and_type_defects

// Covers: XA-01, BRANCH-ADMIT-JSON-UNKNOWN-CALL-BOUNDS-KEY, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS-FIELD-TYPE, BRANCH-ADMIT-JSON-UNKNOWN-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-DUPLICATE-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS
// Contract: call_bounds JSON admission refuses unknown keys, invalid field types, unknown or duplicate transient failure classes, and domain-invalid call bounds fail-closed.
// Arrange: Table of JSON documents with malformed call_bounds objects.
// Act: Call admit_macos_platform_paths_settings for each document.
// Assert: Every case produces the exact expected refusal.
#[test]
fn admit_json_refuses_call_bounds_defects_fail_closed() {
    // Arrange
    let cases = [
        (
            json!({ "schema_version": 1, "call_bounds": { "bogus": 1 } }),
            MacosPlatformPathsSettingsError::UnknownCallBoundsKey,
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "deadline_millis": -5 } }),
            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: MacosCallBoundsKey::DeadlineMillis,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "max_retry_attempts": 256 } }),
            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: MacosCallBoundsKey::MaxRetryAttempts,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "retry_base_backoff_millis": "50" } }),
            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: MacosCallBoundsKey::RetryBaseBackoffMillis,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "retryable_transient_failures": "busy" } }),
            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: MacosCallBoundsKey::RetryableTransientFailures,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "retryable_transient_failures": [1] } }),
            MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: MacosCallBoundsKey::RetryableTransientFailures,
            },
        ),
        (
            json!({ "schema_version": 1, "call_bounds": { "retryable_transient_failures": ["unknown_class"] } }),
            MacosPlatformPathsSettingsError::UnknownTransientFailureClassName,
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
            MacosPlatformPathsSettingsError::DuplicateTransientFailureClass {
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "call_bounds": {
                    "max_retry_attempts": 0,
                    "retry_base_backoff_millis": 50
                }
            }),
            MacosPlatformPathsSettingsError::InvalidCallBounds(
                PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts,
            ),
        ),
    ];

    // Act
    let deps = build_admit_macos_platform_paths_settings_deps();
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_macos_platform_paths_settings(
                    &deps,
                    build_admit_macos_platform_paths_settings_params(),
                    doc,
                ),
                expected,
            )
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_json_refuses_call_bounds_defects_fail_closed

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-UNKNOWN-STORE-ROOT-KEY, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-VALUE-TYPE, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-PATH, BRANCH-ADMIT-JSON-COINCIDING-OVERRIDES, BRANCH-ADMIT-JSON-OVERLAPPING-OVERRIDES
// Contract: store_root_overrides JSON admission refuses unknown store-root keys, non-string values, invalid POSIX paths, coinciding paths, and ancestor/descendant overlapping paths fail-closed.
// Arrange: Table of JSON documents with malformed store_root_overrides maps.
// Act: Call admit_macos_platform_paths_settings for each document.
// Assert: Every case produces the exact expected refusal.
#[test]
fn admit_json_refuses_store_root_override_defects_fail_closed() {
    // Arrange
    let cases = [
        (
            json!({ "schema_version": 1, "store_root_overrides": { "unknown_root": "/tmp/a" } }),
            MacosPlatformPathsSettingsError::UnknownStoreRootKey,
        ),
        (
            json!({ "schema_version": 1, "store_root_overrides": { "config": 42 } }),
            MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
                store_root: StoreRootKind::Config,
            },
        ),
        (
            json!({ "schema_version": 1, "store_root_overrides": { "temporary": "/" } }),
            MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::Temporary,
                reason: MacosOverridePathRejectionReason::RootDirectoryForbidden,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "config": "/Users/holder/shared",
                    "job_store": "/Users/holder/shared"
                }
            }),
            MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::JobStore,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "plaintext_cas": "/Users/holder/ct",
                    "ciphertext_store": "/Users/holder/ct/cipher"
                }
            }),
            MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::PlaintextCas,
                descendant_root: StoreRootKind::CiphertextStore,
            },
        ),
    ];

    // Act
    let deps = build_admit_macos_platform_paths_settings_deps();
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(doc, expected)| {
            (
                admit_macos_platform_paths_settings(
                    &deps,
                    build_admit_macos_platform_paths_settings_params(),
                    doc,
                ),
                expected,
            )
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_json_refuses_store_root_override_defects_fail_closed

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-VALID-DEFAULTS, BRANCH-ADMIT-JSON-VALID-EXPLICIT-OVERRIDES
// Contract: Valid minimal JSON documents populate declared macOS operational defaults (including zero-retry default emptying), and explicit overrides admit bounded values and non-overlapping POSIX paths.
// Arrange: Minimal schema_version-only document, zero-retry omitted-backoff document, and explicit document with custom limits, call_bounds, and overrides.
// Act: Admit all three documents via admit_macos_platform_paths_settings.
// Assert: Each returns Ok(MacosPlatformPathsSettings) with exact expected defaults or explicit values.
#[test]
fn admit_json_applies_declared_macos_defaults_and_admits_explicit_overrides() {
    // Arrange
    let deps = build_admit_macos_platform_paths_settings_deps();
    let minimal_doc = json!({ "schema_version": 1 });
    let zero_retry_doc = json!({
        "schema_version": 1,
        "call_bounds": { "max_retry_attempts": 0 }
    });
    let explicit_doc = json!({
        "schema_version": 1,
        "max_path_bytes": 512,
        "call_bounds": {
            "deadline_millis": 1500,
            "max_retry_attempts": 1,
            "retry_base_backoff_millis": 25,
            "retryable_transient_failures": ["os_environment_lookup_busy"]
        },
        "store_root_overrides": {
            "config": "/Users/holder/Library/Application Support/ChainTorrent/config",
            "logs_and_metrics": "/Users/holder/Library/Logs/ChainTorrent",
            "temporary": "/Users/holder/Library/Caches/ChainTorrent/tmp"
        }
    });

    // Act
    let defaults = admit_macos_platform_paths_settings(
        &deps,
        build_admit_macos_platform_paths_settings_params(),
        minimal_doc,
    )
    .expect("minimal schema_version: 1 document is valid");
    let zero_retry = admit_macos_platform_paths_settings(
        &deps,
        build_admit_macos_platform_paths_settings_params(),
        zero_retry_doc,
    )
    .expect("zero-retry document with omitted backoff/classes is valid");
    let explicit = admit_macos_platform_paths_settings(
        &deps,
        build_admit_macos_platform_paths_settings_params(),
        explicit_doc,
    )
    .expect("explicit macOS settings document is valid");

    // Assert
    assert_eq!(
        defaults.schema_version(),
        MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(defaults.max_path_bytes(), DEFAULT_MACOS_MAX_PATH_BYTES);
    assert_eq!(
        defaults.call_bounds().deadline_millis(),
        DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.call_bounds().max_retry_attempts(),
        DEFAULT_MACOS_MAX_RETRY_ATTEMPTS
    );
    assert_eq!(
        defaults.call_bounds().retry_base_backoff_millis(),
        DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS
    );
    let expected_all_classes: BTreeSet<_> = PlatformPathsTransientFailureClass::ALL
        .into_iter()
        .collect();
    assert_eq!(
        defaults.call_bounds().retryable_transient_failures(),
        &expected_all_classes
    );
    assert!(defaults.store_root_overrides().is_empty());

    assert_eq!(zero_retry.call_bounds().max_retry_attempts(), 0);
    assert_eq!(zero_retry.call_bounds().retry_base_backoff_millis(), 0);
    assert!(
        zero_retry
            .call_bounds()
            .retryable_transient_failures()
            .is_empty()
    );

    assert_eq!(explicit.max_path_bytes(), 512);
    assert_eq!(explicit.call_bounds().deadline_millis(), 1_500);
    assert_eq!(explicit.call_bounds().max_retry_attempts(), 1);
    assert_eq!(explicit.call_bounds().retry_base_backoff_millis(), 25);
    assert_eq!(
        explicit
            .override_for(StoreRootKind::LogsAndMetrics)
            .map(MacosStoreRootOverridePath::as_str),
        Some("/Users/holder/Library/Logs/ChainTorrent")
    );
    assert_eq!(explicit.store_root_overrides().len(), 3);
} // admit_json_applies_declared_macos_defaults_and_admits_explicit_overrides

// Covers: XA-01, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
// Contract: admit_macos_platform_paths_settings_bytes enforces MAX_SETTINGS_JSON_BYTES before parsing, refuses invalid UTF-8/JSON syntax without leaking parser internals, delegates valid JSON to admit_macos_platform_paths_settings, and refuses all persisted regression fixtures.
// Arrange: Oversized payload, malformed UTF-8/JSON payloads, valid JSON payload, and MACOS_SETTINGS_REGRESSION_FIXTURES.
// Act: Call admit_macos_platform_paths_settings_bytes on each input.
// Assert: Oversized returns JsonDocumentBytesExceedLimit, syntax errors return InvalidJsonSyntax, valid JSON delegates cleanly, and every persisted regression fixture fails closed.
#[test]
fn admit_bytes_enforces_byte_limit_syntax_delegation_and_regression_fixtures() {
    // Arrange
    let admit_bytes_fn: AdmitMacosPlatformPathsSettingsBytesFn =
        admit_macos_platform_paths_settings_bytes;
    let deps = build_admit_macos_platform_paths_settings_bytes_deps();
    let oversized = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];
    let syntax_inputs: [&[u8]; 3] = [&[0xFF_u8, 0xFE_u8][..], b"{", b"{\"schema_version\":1,}"];
    let valid_bytes = br#"{"schema_version":1,"max_path_bytes":256}"#;

    // Act
    let oversized_outcome = admit_bytes_fn(
        &deps,
        build_admit_macos_platform_paths_settings_bytes_params(),
        &oversized,
    );
    let syntax_outcomes: Vec<_> = syntax_inputs
        .into_iter()
        .map(|malformed| {
            admit_bytes_fn(
                &deps,
                build_admit_macos_platform_paths_settings_bytes_params(),
                malformed,
            )
        })
        .collect();
    let admitted = admit_bytes_fn(
        &deps,
        build_admit_macos_platform_paths_settings_bytes_params(),
        valid_bytes,
    )
    .expect("valid raw JSON bytes delegate cleanly");
    let regression_outcomes: Vec<_> = MACOS_SETTINGS_REGRESSION_FIXTURES
        .iter()
        .map(|fixture| {
            admit_bytes_fn(
                &deps,
                build_admit_macos_platform_paths_settings_bytes_params(),
                fixture,
            )
        })
        .collect();

    // Assert
    assert_eq!(
        oversized_outcome,
        Err(
            MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    for outcome in syntax_outcomes {
        assert_eq!(
            outcome,
            Err(MacosPlatformPathsSettingsError::InvalidJsonSyntax)
        );
    }
    assert_eq!(admitted.max_path_bytes(), 256);
    for outcome in regression_outcomes {
        assert!(outcome.is_err());
    }
} // admit_bytes_enforces_byte_limit_syntax_delegation_and_regression_fixtures

proptest! {
    // Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
    // Contract: Every payload emitted by arb_malformed_macos_settings_json_bytes fails closed through admit_macos_platform_paths_settings_bytes with non-empty Display output.
    // Arrange: Shrinking proptest strategy arb_malformed_macos_settings_json_bytes().
    // Act: Pass generated raw bytes to admit_macos_platform_paths_settings_bytes.
    // Assert: Outcome is always Err and Display output is non-empty.
    #[test]
    fn malformed_settings_generator_always_refuses_fail_closed(
        raw_bytes in arb_malformed_macos_settings_json_bytes()
    ) {
        // Arrange
        let deps = build_admit_macos_platform_paths_settings_bytes_deps();
        let params = build_admit_macos_platform_paths_settings_bytes_params();

        // Act
        let outcome = admit_macos_platform_paths_settings_bytes(&deps, params, &raw_bytes);

        // Assert
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert!(!err.to_string().is_empty());
        }
    }
} // malformed_settings_generator_always_refuses_fail_closed
