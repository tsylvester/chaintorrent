//! Unit tests covering JSON and raw-byte settings admission and pre-decode structural ceilings for [`super`].

use platform_paths_port::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsDeclarationError,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use serde_json::{Map, Value, json};

use super::{
    AdmitWindowsPlatformPathsSettingsBytesFn, AdmitWindowsPlatformPathsSettingsFn,
    DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_WINDOWS_MAX_PATH_BYTES,
    DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS, DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsCallBoundsKey,
    WindowsOverridePathRejectionReason, WindowsPlatformPathsSettingsError,
    WindowsSettingsTopLevelKey, admit_windows_platform_paths_settings,
    admit_windows_platform_paths_settings_bytes,
    build_admit_windows_platform_paths_settings_bytes_deps,
    build_admit_windows_platform_paths_settings_bytes_params,
    build_admit_windows_platform_paths_settings_deps,
    build_admit_windows_platform_paths_settings_params,
    build_valid_windows_platform_paths_settings_json,
};

/// Covers: XA-01, BRANCH-ADMIT-JSON-DEPTH-EXCEEDED, BRANCH-ADMIT-JSON-NODES-EXCEEDED, BRANCH-ADMIT-JSON-OBJECT-KEYS-EXCEEDED, BRANCH-ADMIT-JSON-STRING-BYTES-EXCEEDED, BRANCH-ADMIT-JSON-ARRAY-LEN-EXCEEDED
/// Contract: Pre-decode structural walk enforces depth, node count, object key count, string byte length, and array length ceilings fail-closed.
/// Arrange: five JSON documents violating each structural ceiling by one unit.
/// Act: invoke admit_windows_platform_paths_settings on each document.
/// Assert: each returns its exact structural-ceiling WindowsPlatformPathsSettingsError variant.
#[test]
fn admit_json_enforces_all_pre_decode_structural_ceilings() {
    // Arrange
    let too_deep = json!({"a": {"b": {"c": {"d": {"e": 1}}}}});
    let mut too_many_keys_map = Map::new();
    for idx in 0..=MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
        too_many_keys_map.insert(format!("k{idx}"), Value::from(1_u64));
    }
    let too_many_keys = Value::Object(too_many_keys_map);

    let mut too_many_nodes_root = Map::new();
    for group in 0..8_usize {
        let mut child = Map::new();
        for item in 0..8_usize {
            child.insert(format!("n{item}"), Value::from(1_u64));
        }
        too_many_nodes_root.insert(format!("g{group}"), Value::Object(child));
    }
    let too_many_nodes = Value::Object(too_many_nodes_root);

    let oversized_string = json!({
        "schema_version": 1,
        "store_root_overrides": {
            "config": "x".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1))
        }
    });
    let oversized_array_items: Vec<Value> = (0..=MAX_SETTINGS_JSON_ARRAY_LEN)
        .map(|_| Value::from("os_environment_lookup_busy"))
        .collect();
    let oversized_array = json!({
        "schema_version": 1,
        "call_bounds": { "retryable_transient_failures": oversized_array_items }
    });

    // Act
    let admit: AdmitWindowsPlatformPathsSettingsFn = admit_windows_platform_paths_settings;
    let deps = build_admit_windows_platform_paths_settings_deps();
    let deep_res = admit(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        too_deep,
    );
    let keys_res = admit(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        too_many_keys,
    );
    let nodes_res = admit(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        too_many_nodes,
    );
    let string_res = admit(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        oversized_string,
    );
    let array_res = admit(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        oversized_array,
    );

    // Assert
    assert_eq!(
        deep_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                max_allowed: MAX_SETTINGS_JSON_DEPTH,
            }
        )
    );
    assert_eq!(
        keys_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
                actual_keys: MAX_SETTINGS_JSON_KEYS_PER_OBJECT.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
            }
        )
    );
    assert_eq!(
        nodes_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            }
        )
    );
    assert_eq!(
        string_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                actual_bytes: MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
            }
        )
    );
    assert_eq!(
        array_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                actual_len: MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
            }
        )
    );
} // admit_json_enforces_all_pre_decode_structural_ceilings

/// Covers: XA-01, ST-02, BRANCH-ADMIT-JSON-ROOT-NOT-OBJECT, BRANCH-ADMIT-JSON-UNKNOWN-TOP-LEVEL-KEY, BRANCH-ADMIT-JSON-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-JSON-INVALID-TOP-LEVEL-FIELD-TYPE, BRANCH-ADMIT-JSON-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-JSON-UNKNOWN-CALL-BOUNDS-KEY, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS-FIELD-TYPE, BRANCH-ADMIT-JSON-UNKNOWN-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-DUPLICATE-TRANSIENT-FAILURE-CLASS, BRANCH-ADMIT-JSON-UNKNOWN-STORE-ROOT-KEY, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-VALUE-TYPE
/// Contract: admit_windows_platform_paths_settings refuses non-object roots, unknown/missing/wrong-type fields, unknown/duplicate transient failure classes, and unknown/non-string override entries fail-closed.
/// Arrange: table of malformed JSON documents paired with their exact expected WindowsPlatformPathsSettingsError.
/// Act: invoke admit_windows_platform_paths_settings on each document.
/// Assert: every call returns the exact expected error.
#[test]
fn admit_json_refuses_schema_key_type_and_closed_set_violations() {
    // Arrange
    let cases = [
        (
            json!([1, 2]),
            WindowsPlatformPathsSettingsError::RootDocumentMustBeObject,
        ),
        (
            json!({"schema_version": 1, "rogue": true}),
            WindowsPlatformPathsSettingsError::UnknownTopLevelKey,
        ),
        (
            json!({}),
            WindowsPlatformPathsSettingsError::MissingSchemaVersion,
        ),
        (
            json!({"schema_version": "1"}),
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({"schema_version": 70_000}),
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::SchemaVersion,
            },
        ),
        (
            json!({"schema_version": 2}),
            WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: 2,
                supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            },
        ),
        (
            json!({"schema_version": 1, "max_path_bytes": "260"}),
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::MaxPathBytes,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": []}),
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::CallBounds,
            },
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": 12}),
            WindowsPlatformPathsSettingsError::InvalidFieldType {
                key: WindowsSettingsTopLevelKey::StoreRootOverrides,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"rogue": 1}}),
            WindowsPlatformPathsSettingsError::UnknownCallBoundsKey,
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"deadline_millis": -5}}),
            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: WindowsCallBoundsKey::DeadlineMillis,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 300}}),
            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: WindowsCallBoundsKey::MaxRetryAttempts,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retry_base_backoff_millis": "50"}}),
            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: WindowsCallBoundsKey::RetryBaseBackoffMillis,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": [123]}}),
            WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: WindowsCallBoundsKey::RetryableTransientFailures,
            },
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"retryable_transient_failures": ["not_a_class"]}}),
            WindowsPlatformPathsSettingsError::UnknownTransientFailureClassName,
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
            WindowsPlatformPathsSettingsError::DuplicateTransientFailureClass {
                failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            },
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": {"not_a_root": r"C:\App\X"}}),
            WindowsPlatformPathsSettingsError::UnknownStoreRootKey,
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": {"config": 42}}),
            WindowsPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
                store_root: StoreRootKind::Config,
            },
        ),
    ];

    // Act
    let deps = build_admit_windows_platform_paths_settings_deps();
    let results: Vec<_> = cases
        .into_iter()
        .map(|(document, expected)| {
            let res = admit_windows_platform_paths_settings(
                &deps,
                build_admit_windows_platform_paths_settings_params(),
                document,
            );
            (res, expected)
        })
        .collect();

    // Assert
    for (res, expected) in results {
        assert_eq!(res, Err(expected));
    }
} // admit_json_refuses_schema_key_type_and_closed_set_violations

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-INVALID-PATH-BYTE-LIMIT, BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS, BRANCH-ADMIT-JSON-INVALID-OVERRIDE-PATH, BRANCH-ADMIT-JSON-COINCIDING-OVERRIDES, BRANCH-ADMIT-JSON-OVERLAPPING-OVERRIDES
/// Contract: admit_windows_platform_paths_settings delegates domain validation through WindowsPlatformPathsSettings::try_new to refuse out-of-range limits, invalid call bounds, invalid override paths, and coinciding/overlapping overrides.
/// Arrange: five JSON documents isolating each domain refusal.
/// Act: invoke admit_windows_platform_paths_settings on each document.
/// Assert: each returns the exact expected domain refusal error.
#[test]
fn admit_json_delegates_domain_validation_refusals() {
    // Arrange
    let cases = [
        (
            json!({"schema_version": 1, "max_path_bytes": 15}),
            WindowsPlatformPathsSettingsError::InvalidPathByteLimit(
                PlatformPathsDeclarationError::PathBytesOutOfBounds {
                    max_path_bytes: 15,
                    min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                    max_allowed: MAX_STORE_ROOT_PATH_BYTES,
                },
            ),
        ),
        (
            json!({"schema_version": 1, "call_bounds": {"max_retry_attempts": 1, "retryable_transient_failures": []}}),
            WindowsPlatformPathsSettingsError::InvalidCallBounds(
                PlatformPathsDeclarationError::EmptyRetryableTransientFailures,
            ),
        ),
        (
            json!({"schema_version": 1, "store_root_overrides": {"config": r"C:\ChainTorrent\CON"}}),
            WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::Config,
                reason: WindowsOverridePathRejectionReason::ContainsNonCanonicalSegment,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "config": r"C:\App\Shared",
                    "temporary": r"c:\app\shared"
                }
            }),
            WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::Temporary,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "store_root_overrides": {
                    "config": r"C:\App",
                    "plaintext_cas": r"c:\app\cas"
                }
            }),
            WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::Config,
                descendant_root: StoreRootKind::PlaintextCas,
            },
        ),
    ];

    // Act
    let deps = build_admit_windows_platform_paths_settings_deps();
    let results: Vec<_> = cases
        .into_iter()
        .map(|(document, expected)| {
            let res = admit_windows_platform_paths_settings(
                &deps,
                build_admit_windows_platform_paths_settings_params(),
                document,
            );
            (res, expected)
        })
        .collect();

    // Assert
    for (res, expected) in results {
        assert_eq!(res, Err(expected));
    }
} // admit_json_delegates_domain_validation_refusals

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-JSON-VALID-DEFAULTS, BRANCH-ADMIT-JSON-VALID-EXPLICIT-OVERRIDES
/// Contract: admit_windows_platform_paths_settings applies declared Windows defaults (including zero-retry empty-set and 0-backoff defaults) and admits explicit valid overrides.
/// Arrange: minimal schema-only JSON, zero-retry omitted-backoff JSON, and full explicit overrides JSON from build_valid_windows_platform_paths_settings_json.
/// Act: invoke admit_windows_platform_paths_settings on all three documents.
/// Assert: defaults match declared constants, zero-retry document admits 0 backoff and empty transient set, and explicit document admits all six overrides.
#[test]
fn admit_json_applies_declared_defaults_and_admits_explicit_overrides() {
    // Arrange
    let deps = build_admit_windows_platform_paths_settings_deps();
    let minimal = json!({"schema_version": 1});
    let zero_retry = json!({
        "schema_version": 1,
        "max_path_bytes": 260,
        "call_bounds": { "max_retry_attempts": 0 }
    });
    let explicit = build_valid_windows_platform_paths_settings_json();

    // Act
    let min_res = admit_windows_platform_paths_settings(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        minimal,
    );
    let zero_res = admit_windows_platform_paths_settings(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        zero_retry,
    );
    let explicit_res = admit_windows_platform_paths_settings(
        &deps,
        build_admit_windows_platform_paths_settings_params(),
        explicit,
    );

    // Assert
    assert!(min_res.is_ok());
    if let Ok(settings) = min_res {
        assert_eq!(settings.max_path_bytes(), DEFAULT_WINDOWS_MAX_PATH_BYTES);
        assert_eq!(
            settings.call_bounds().deadline_millis(),
            DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS
        );
        assert_eq!(
            settings.call_bounds().max_retry_attempts(),
            DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS
        );
        assert_eq!(
            settings.call_bounds().retry_base_backoff_millis(),
            DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS
        );
        assert_eq!(
            settings.call_bounds().retryable_transient_failures().len(),
            PlatformPathsTransientFailureClass::ALL.len()
        );
        assert!(settings.store_root_overrides().is_empty());
    }

    assert!(zero_res.is_ok());
    if let Ok(settings) = zero_res {
        assert_eq!(settings.max_path_bytes(), 260);
        assert_eq!(settings.call_bounds().max_retry_attempts(), 0);
        assert_eq!(settings.call_bounds().retry_base_backoff_millis(), 0);
        assert!(
            settings
                .call_bounds()
                .retryable_transient_failures()
                .is_empty()
        );
    }

    assert!(explicit_res.is_ok());
    if let Ok(settings) = explicit_res {
        assert_eq!(
            settings.store_root_overrides().len(),
            StoreRootKind::ALL.len()
        );
    }
} // admit_json_applies_declared_defaults_and_admits_explicit_overrides

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: admit_windows_platform_paths_settings_bytes refuses oversized payloads before parsing, refuses invalid UTF-8/JSON syntax, and delegates valid JSON bytes identically to admit_windows_platform_paths_settings.
/// Arrange: an oversized byte vector (MAX_SETTINGS_JSON_BYTES + 1), invalid UTF-8 bytes, malformed JSON bytes, and valid JSON bytes.
/// Act: invoke admit_windows_platform_paths_settings_bytes on each input.
/// Assert: oversized returns JsonDocumentBytesExceedLimit, invalid UTF-8/JSON returns InvalidJsonSyntax, and valid JSON returns Ok matching admit_windows_platform_paths_settings.
#[test]
fn admit_bytes_enforces_byte_limit_syntax_and_delegation() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0xFD];
    let bad_json = br#"{"schema_version": 1"#;
    let valid_json = br#"{"schema_version": 1, "max_path_bytes": 512}"#;

    // Act
    let admit_bytes: AdmitWindowsPlatformPathsSettingsBytesFn =
        admit_windows_platform_paths_settings_bytes;
    let bytes_deps = build_admit_windows_platform_paths_settings_bytes_deps();
    let value_deps = build_admit_windows_platform_paths_settings_deps();
    let oversized_res = admit_bytes(
        &bytes_deps,
        build_admit_windows_platform_paths_settings_bytes_params(),
        &oversized,
    );
    let bad_utf8_res = admit_bytes(
        &bytes_deps,
        build_admit_windows_platform_paths_settings_bytes_params(),
        &bad_utf8,
    );
    let bad_json_res = admit_bytes(
        &bytes_deps,
        build_admit_windows_platform_paths_settings_bytes_params(),
        bad_json,
    );
    let valid_res = admit_bytes(
        &bytes_deps,
        build_admit_windows_platform_paths_settings_bytes_params(),
        valid_json,
    );
    let delegated_expected = admit_windows_platform_paths_settings(
        &value_deps,
        build_admit_windows_platform_paths_settings_params(),
        json!({"schema_version": 1, "max_path_bytes": 512}),
    );

    // Assert
    assert_eq!(
        oversized_res,
        Err(
            WindowsPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        bad_utf8_res,
        Err(WindowsPlatformPathsSettingsError::InvalidJsonSyntax)
    );
    assert_eq!(
        bad_json_res,
        Err(WindowsPlatformPathsSettingsError::InvalidJsonSyntax)
    );
    assert_eq!(valid_res, delegated_expected);
} // admit_bytes_enforces_byte_limit_syntax_and_delegation
