//! Unit tests covering secret-free [`super::WindowsPlatformPathsSettingsError`] `Display`/`Error::source` formatting and fuzz regression fixture replay.

use std::error::Error;

use platform_paths_port::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsDeclarationError,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;

use super::{
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsCallBoundsKey,
    WindowsOverridePathRejectionReason, WindowsPlatformPathsSettingsDomain,
    WindowsPlatformPathsSettingsError, WindowsSettingsTopLevelKey,
    admit_windows_platform_paths_settings_bytes, arb_malformed_windows_settings_json_bytes,
    build_admit_windows_platform_paths_settings_bytes_deps,
    build_admit_windows_platform_paths_settings_bytes_params, windows_settings_regression_fixtures,
};

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every WindowsPlatformPathsSettingsError variant produces non-empty secret-free Display text and exposes Error::source() for InvalidPathByteLimit and InvalidCallBounds only.
/// Arrange: one instance of every WindowsPlatformPathsSettingsError variant.
/// Act: format each with Display and inspect Error::source() with downcast_ref::<PlatformPathsDeclarationError>().
/// Assert: every Display string is non-empty, wrapped declaration errors preserve their exact PlatformPathsDeclarationError source, and all local variants return None from source().
#[test]
fn settings_error_display_is_non_empty_and_source_preserves_declaration_errors() {
    // Arrange
    let path_decl_err = PlatformPathsDeclarationError::PathBytesOutOfBounds {
        max_path_bytes: 8,
        min_allowed: MIN_STORE_ROOT_PATH_BYTES,
        max_allowed: MAX_STORE_ROOT_PATH_BYTES,
    };
    let bounds_decl_err = PlatformPathsDeclarationError::EmptyRetryableTransientFailures;
    let variants = [
        WindowsPlatformPathsSettingsError::UnknownIdentifierName {
            domain: WindowsPlatformPathsSettingsDomain::TopLevelKey,
        },
        WindowsPlatformPathsSettingsError::UnknownWireCode {
            domain: WindowsPlatformPathsSettingsDomain::CallBoundsKey,
            wire_code: 0,
        },
        WindowsPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
            actual_bytes: 20_000,
            max_allowed: MAX_SETTINGS_JSON_BYTES,
        },
        WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
            max_allowed: MAX_SETTINGS_JSON_DEPTH,
        },
        WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
            max_allowed: MAX_SETTINGS_JSON_NODES,
        },
        WindowsPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
            actual_keys: 20,
            max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
        },
        WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit {
            actual_bytes: 5_000,
            max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
        },
        WindowsPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
            actual_len: 10,
            max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
        },
        WindowsPlatformPathsSettingsError::InvalidJsonSyntax,
        WindowsPlatformPathsSettingsError::RootDocumentMustBeObject,
        WindowsPlatformPathsSettingsError::UnknownTopLevelKey,
        WindowsPlatformPathsSettingsError::MissingSchemaVersion,
        WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version: 9,
            supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        },
        WindowsPlatformPathsSettingsError::InvalidFieldType {
            key: WindowsSettingsTopLevelKey::SchemaVersion,
        },
        WindowsPlatformPathsSettingsError::UnknownCallBoundsKey,
        WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType {
            key: WindowsCallBoundsKey::DeadlineMillis,
        },
        WindowsPlatformPathsSettingsError::UnknownTransientFailureClassName,
        WindowsPlatformPathsSettingsError::DuplicateTransientFailureClass {
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        },
        WindowsPlatformPathsSettingsError::UnknownStoreRootKey,
        WindowsPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
            store_root: StoreRootKind::Config,
        },
        WindowsPlatformPathsSettingsError::InvalidPathByteLimit(path_decl_err),
        WindowsPlatformPathsSettingsError::InvalidCallBounds(bounds_decl_err),
        WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
            store_root: StoreRootKind::Config,
            reason: WindowsOverridePathRejectionReason::RootDirectoryForbidden,
        },
        WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides {
            first_root: StoreRootKind::Config,
            second_root: StoreRootKind::Temporary,
        },
        WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides {
            ancestor_root: StoreRootKind::Config,
            descendant_root: StoreRootKind::PlaintextCas,
        },
    ];

    // Act
    let inspected: Vec<_> = variants
        .into_iter()
        .map(|err| {
            let rendered = err.to_string();
            let downcast = err
                .source()
                .and_then(|s| s.downcast_ref::<PlatformPathsDeclarationError>())
                .copied();
            let has_source = err.source().is_some();
            (err, rendered, downcast, has_source)
        })
        .collect();

    // Assert
    for (err, rendered, downcast, has_source) in inspected {
        assert!(!rendered.is_empty());
        match err {
            WindowsPlatformPathsSettingsError::InvalidPathByteLimit(expected)
            | WindowsPlatformPathsSettingsError::InvalidCallBounds(expected) => {
                assert_eq!(downcast, Some(expected));
            }
            WindowsPlatformPathsSettingsError::UnknownIdentifierName { .. }
            | WindowsPlatformPathsSettingsError::UnknownWireCode { .. }
            | WindowsPlatformPathsSettingsError::JsonDocumentBytesExceedLimit { .. }
            | WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { .. }
            | WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { .. }
            | WindowsPlatformPathsSettingsError::JsonObjectKeysExceedLimit { .. }
            | WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit { .. }
            | WindowsPlatformPathsSettingsError::JsonArrayLengthExceedsLimit { .. }
            | WindowsPlatformPathsSettingsError::InvalidJsonSyntax
            | WindowsPlatformPathsSettingsError::RootDocumentMustBeObject
            | WindowsPlatformPathsSettingsError::UnknownTopLevelKey
            | WindowsPlatformPathsSettingsError::MissingSchemaVersion
            | WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion { .. }
            | WindowsPlatformPathsSettingsError::InvalidFieldType { .. }
            | WindowsPlatformPathsSettingsError::UnknownCallBoundsKey
            | WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType { .. }
            | WindowsPlatformPathsSettingsError::UnknownTransientFailureClassName
            | WindowsPlatformPathsSettingsError::DuplicateTransientFailureClass { .. }
            | WindowsPlatformPathsSettingsError::UnknownStoreRootKey
            | WindowsPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { .. }
            | WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { .. }
            | WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides { .. }
            | WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides { .. } => {
                assert!(!has_source);
            }
        }
    }
} // settings_error_display_is_non_empty_and_source_preserves_declaration_errors

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: Every persisted regression fixture and every sample generated by arb_malformed_windows_settings_json_bytes is refused fail-closed without panicking.
/// Arrange: windows_settings_regression_fixtures() and proptest runner over arb_malformed_windows_settings_json_bytes().
/// Act: pass each byte slice to admit_windows_platform_paths_settings_bytes.
/// Assert: every fixture and generated malformed payload returns Err(_) with non-empty Display output.
#[test]
fn malformed_regression_fixtures_and_proptest_samples_are_refused_fail_closed() {
    // Arrange
    let deps = build_admit_windows_platform_paths_settings_bytes_deps();
    let fixtures = windows_settings_regression_fixtures();
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let strategy = arb_malformed_windows_settings_json_bytes();
    let samples: Vec<Vec<u8>> = (0..64_usize)
        .map(|_| {
            strategy
                .new_tree(&mut runner)
                .map(|tree| tree.current())
                .unwrap_or_default()
        })
        .collect();

    // Act
    let fixture_results: Vec<_> = fixtures
        .iter()
        .map(|fixture| {
            admit_windows_platform_paths_settings_bytes(
                &deps,
                build_admit_windows_platform_paths_settings_bytes_params(),
                fixture,
            )
        })
        .collect();
    let sample_results: Vec<_> = samples
        .iter()
        .map(|sample| {
            admit_windows_platform_paths_settings_bytes(
                &deps,
                build_admit_windows_platform_paths_settings_bytes_params(),
                sample,
            )
        })
        .collect();

    // Assert
    for res in fixture_results {
        assert!(res.is_err());
        if let Err(err) = res {
            assert!(!err.to_string().is_empty());
        }
    }
    for res in sample_results {
        assert!(res.is_err());
        if let Err(err) = res {
            assert!(!err.to_string().is_empty());
        }
    }
} // malformed_regression_fixtures_and_proptest_samples_are_refused_fail_closed
